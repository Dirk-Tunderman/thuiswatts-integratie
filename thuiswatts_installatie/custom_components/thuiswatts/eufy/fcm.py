"""Eufy's events (a ring, motion, a person) arrive as Google push messages: this receives them (DIR-2207).

Our own code (P8), after the mega-yfue eufy-sdk (read only): src/transport/push/fcm.ts, push-client.ts, proto.ts. The
house registers once as the Eufy app's Firebase client (Eufy's constants), keeps the credentials in Home Assistant's
storage, and holds one TLS connection to mtalk.google.com:5228 (Google's MCS). Eufy sends what the account would show
on a phone. Nothing is ever sent to a device; a message only becomes an event in the report and, with a picture, a photo.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable
from contextlib import suppress
import json
import logging
import os
import re
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

from aiohttp import ClientSession, ClientTimeout

_LOGGER = logging.getLogger(__name__)

PROJECT_ID = "batterycam-3250a"
API_KEY = "AIzaSyCSz1uxGrHXsEktm7O3_wv-uLGpC9BvXR8"
APP_ID = "1:348804314802:android:440a6773b3620da7"
SENDER_ID = "348804314802"
PACKAGE = "com.oceanwing.battery.cam"
CERT_SHA1 = "F051262F9F99B638F3C76DE349830638555B4A0A"
MCS_HOST, MCS_PORT, MCS_VERSION = "mtalk.google.com", 5228, 41
HEARTBEAT = 5 * 60
STILTE = HEARTBEAT + 60
TIMEOUT = ClientTimeout(total=20)
TAG_PING, TAG_ACK, TAG_LOGIN, TAG_LOGIN_ANTWOORD, TAG_CLOSE, TAG_DATA = 0, 1, 2, 3, 4, 8

# Eufy's event codes (src/model/push-events.ts): only what we show
SOORTEN = {3103: "aanbellen", 3101: "beweging", 14: "beweging", 3102: "persoon", 3111: "persoon", 3112: "persoon",
           3301: "pakket", 3302: "pakket", 3304: "pakket"}


# ---- a small protobuf: varints, length-delimited, fixed64 (only what checkin and MCS need) ----
def varint(n: int) -> bytes:
    out = bytearray()
    n &= (1 << 64) - 1
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def veld(nr: int, waarde: Any) -> bytes:
    """One field: an int as varint (wire 0), bytes/str/an encoded message as length-delimited (wire 2)."""
    if isinstance(waarde, bool):
        return varint(nr << 3) + varint(int(waarde))
    if isinstance(waarde, int):
        return varint(nr << 3) + varint(waarde)
    data = waarde.encode("utf-8") if isinstance(waarde, str) else bytes(waarde)
    return varint((nr << 3) | 2) + varint(len(data)) + data


def lees_varint(buf: bytes, i: int) -> tuple[int, int]:
    n = shift = 0
    while True:
        if i >= len(buf):
            raise ValueError("truncated varint")
        b = buf[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, i
        shift += 7
        if shift > 70:
            raise ValueError("bad varint")


def lees(buf: bytes) -> dict[int, list[Any]]:
    """Every field of a message: {nr: [values]} (varint ints, fixed64 ints, length-delimited bytes)."""
    out: dict[int, list[Any]] = {}
    i = 0
    while i < len(buf):
        sleutel, i = lees_varint(buf, i)
        nr, wire = sleutel >> 3, sleutel & 7
        if wire == 0:
            v, i = lees_varint(buf, i)
        elif wire == 1:
            v, i = int.from_bytes(buf[i:i + 8], "little"), i + 8
        elif wire == 2:
            n, i = lees_varint(buf, i)
            v, i = buf[i:i + n], i + n
        elif wire == 5:
            v, i = int.from_bytes(buf[i:i + 4], "little"), i + 4
        else:
            raise ValueError("wire type")
        out.setdefault(nr, []).append(v)
    return out


def checkin_verzoek() -> bytes:
    build = veld(1, "google/razor/flo:5.0.1/LRX22C/1602158:user/release-keys") + veld(2, "flo") + veld(3, "google") + veld(4, "FLO-04.04") + veld(6, "android-google")
    checkin = veld(1, build) + veld(2, 0)
    return (veld(2, 0) + veld(4, checkin) + veld(6, "en") + veld(7, 1234567890) + veld(12, "GMT") + veld(14, 3)
            + veld(20, 0) + veld(22, 0))


def login_verzoek(android_id: str, security_token: str, gezien: list[str]) -> bytes:
    msg = (veld(1, "chrome-63.0.3234.0") + veld(2, "mcs.android.com") + veld(3, android_id) + veld(4, android_id)
           + veld(5, security_token) + veld(6, f"android-{int(android_id):x}") + veld(8, veld(1, "new_vc") + veld(2, "1")))
    for pid in gezien:
        msg += veld(10, pid)
    return msg + veld(12, False) + veld(14, True) + veld(16, 2) + veld(17, 1)


# ---- Eufy's message to one event ----
def _diep(obj: Any, sleutels: tuple[str, ...]) -> Any:
    """The deepest value of the first key found, payloads nested as objects or JSON strings."""
    gevonden = None
    stack = [obj]
    while stack:
        o = stack.pop(0)
        if isinstance(o, str) and o[:1] in "{[":
            with suppress(ValueError):
                o = json.loads(o)
        if isinstance(o, dict):
            for k in sleutels:
                if o.get(k) not in (None, ""):
                    gevonden = o[k]
                    break
            stack.extend(v for v in o.values() if isinstance(v, (dict, str)))
    return gevonden


def payload_van(app_data: dict[str, str]) -> dict[str, Any]:
    data: dict[str, Any] = {k: v for k, v in app_data.items() if k != "payload"}
    if "payload" in app_data:
        raw = app_data["payload"]
        try:
            tekst = base64.b64decode(raw).split(b"\x00", 1)[0].decode("utf-8")
        except ValueError:
            tekst = raw
        try:
            data["payload"] = json.loads(tekst)
        except ValueError:
            data["payload"] = tekst
    return data


def gebeurtenis(app_data: dict[str, str], nu: float | None = None) -> dict[str, Any] | None:
    """{serial, station, soort, t, foto, uid} for a ring, motion, person or parcel; None for anything else."""
    data = payload_van(app_data)
    try:
        code = int(_diep(data, ("event_type", "a")))
    except (TypeError, ValueError):
        return None
    soort = SOORTEN.get(code)
    serial = _diep(data, ("device_sn",)) or _diep(data, ("s",))
    if not soort or not isinstance(serial, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", serial):
        return None
    station = _diep(data, ("station_sn", "s"))
    foto = _diep(data, ("pic_url", "thumbnail"))
    t = nu if nu is not None else time.time()
    for k in ("event_time", "trigger_time", "create_time", "push_time"):
        with suppress(TypeError, ValueError):
            v = float(_diep(data, (k,)))
            v = v / 1000 if v > 1e12 else v
            if abs(v - t) < 86400 * 2:
                t = v
                break
    return {"serial": serial, "station": station if isinstance(station, str) and station != serial else None, "soort": soort, "t": t,
            "foto": foto if isinstance(foto, str) else None, "uid": str(_diep(data, ("unique_id", "session_id")) or "")}


class FcmPush:
    """Register once, then keep the MCS connection and hand every Eufy message on."""

    def __init__(self, http: ClientSession, creds: dict[str, Any] | None, bericht: Callable[[dict[str, str]], Awaitable[None]],
                 test_url: str | None = None) -> None:
        self.http = http
        self.creds = creds
        self._bericht = bericht
        self.test_url = test_url.rstrip("/") if test_url else None  # TEST ONLY: the fake cloud, plain TCP for MCS
        self.gezien: list[str] = []
        self.verbonden = False

    def _url(self, host: str, path: str) -> str:
        return f"{self.test_url}/{host}{path}" if self.test_url else f"https://{host}{path}"

    async def registreer(self) -> dict[str, Any]:
        """Firebase installation, Android checkin, GCM register: the token Eufy pushes to."""
        b = bytearray(os.urandom(17))
        b[0] = 0b01110000 + (b[0] % 0b00010000)
        fid = base64.urlsafe_b64encode(bytes(b)).decode().rstrip("=")[:22]
        async with self.http.post(self._url("firebaseinstallations.googleapis.com", f"/v1/projects/{PROJECT_ID}/installations"),
                                  json={"fid": fid, "appId": APP_ID, "authVersion": "FIS_v2", "sdkVersion": "a:16.3.1"}, timeout=TIMEOUT,
                                  headers={"X-Android-Package": PACKAGE, "X-Android-Cert": CERT_SHA1, "x-goog-api-key": API_KEY}) as r:
            if r.status != 200:
                raise ConnectionError(f"installations {r.status}")
            inst = await r.json(content_type=None)
        fis = ((inst or {}).get("authToken") or {}).get("token")
        async with self.http.post(self._url("android.clients.google.com", "/checkin"), data=checkin_verzoek(), timeout=TIMEOUT,
                                  headers={"Content-Type": "application/x-protobuf"}) as r:
            if r.status != 200:
                raise ConnectionError(f"checkin {r.status}")
            antwoord = lees(await r.read())
        android_id, security = (antwoord.get(7) or [None])[0], (antwoord.get(8) or [None])[0]
        if not android_id or not security:
            raise ConnectionError("checkin without id")
        android_id, security = str(android_id), str(security)
        form = {"X-subtype": SENDER_ID, "sender": SENDER_ID, "X-app_ver": "741", "X-osv": "25", "X-cliv": "fiid-20.2.0", "X-gmsv": "201216023",
                "X-appid": fid, "X-scope": "*", "X-Goog-Firebase-Installations-Auth": fis or "", "X-gmp_app_id": APP_ID,
                "X-firebase-app-name-hash": "R1dAH9Ui7M-ynoznwBdw01tLxhI", "X-Firebase-Client-Log-Type": "1", "app": PACKAGE,
                "device": android_id, "app_ver": "741", "gcm_ver": "201216023", "plat": "0", "cert": CERT_SHA1, "target_ver": "28"}
        token = None
        for poging in range(1, 6):
            async with self.http.post(self._url("android.clients.google.com", "/c2dm/register3"), data=form, timeout=TIMEOUT,
                                      headers={"Authorization": f"AidLogin {android_id}:{security}", "app": PACKAGE, "gcm_ver": "201216023",
                                               "User-Agent": "Android-GCM/1.5"}) as r:
                m = re.search(r"token=(.+)", await r.text())
            if m:
                token = m.group(1).strip()
                break
            await asyncio.sleep(poging)
        if not token:
            raise ConnectionError("register3 without token")
        self.creds = {"fid": fid, "android_id": android_id, "security_token": security, "token": token, "gemaakt": int(time.time())}
        return self.creds

    async def _open(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self.test_url:
            async with self.http.get(f"{self.test_url}/_fake/mcs", timeout=TIMEOUT) as r:
                poort = int((await r.json(content_type=None))["poort"])
            return await asyncio.open_connection(urlsplit(self.test_url).hostname, poort)
        return await asyncio.open_connection(MCS_HOST, MCS_PORT, ssl=ssl.create_default_context(), server_hostname=MCS_HOST)

    async def run(self) -> None:
        """Connect, log in, read; reconnect with a growing pause. Cancelled on unload."""
        pauze, mislukt = 5, 0
        while True:
            try:
                await self._sessie()
                pauze, mislukt = 5, 0
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001 - a dropped connection only waits and comes back
                mislukt += 1
                _LOGGER.debug("Thuiswatts Eufy push connection: %s", type(err).__name__)
            self.verbonden = False
            await asyncio.sleep(pauze)
            pauze = pauze + 10 if pauze < 60 else min(pauze + 60, 600)

    async def _sessie(self) -> None:
        assert self.creds
        reader, writer = await self._open()
        try:
            login = login_verzoek(self.creds["android_id"], self.creds["security_token"], self.gezien[-200:])
            writer.write(bytes([MCS_VERSION, TAG_LOGIN]) + varint(len(login)) + login)
            await writer.drain()
            versie = await asyncio.wait_for(reader.readexactly(1), 30)
            if versie[0] < 38:
                raise ConnectionError("mcs version")
            async def pinger() -> None:
                while True:
                    await asyncio.sleep(HEARTBEAT)
                    writer.write(bytes([TAG_PING]) + varint(0))
                    await writer.drain()

            ping = asyncio.ensure_future(pinger())
            try:
                await self._lees_frames(reader, writer)
            finally:
                ping.cancel()
        finally:
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()

    async def _lees_frames(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while True:
            tag, body = await asyncio.wait_for(self._frame(reader), STILTE)
            if tag == TAG_LOGIN_ANTWOORD:
                if lees(body).get(3):
                    raise ConnectionError("mcs login refused")
                self.verbonden = True
                self.gezien.clear()
            elif tag == TAG_PING:
                writer.write(bytes([TAG_ACK]) + varint(0))
                await writer.drain()
            elif tag == TAG_CLOSE:
                return
            elif tag == TAG_DATA:
                await self._data(body)

    async def _frame(self, reader: asyncio.StreamReader) -> tuple[int, bytes]:
        tag = (await reader.readexactly(1))[0]
        n = shift = 0
        while True:
            b = (await reader.readexactly(1))[0]
            n |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
            if shift > 35:
                raise ConnectionError("frame length")
        if n > 1_000_000:
            raise ConnectionError("frame too big")
        return tag, (await reader.readexactly(n)) if n else b""

    async def _data(self, body: bytes) -> None:
        msg = lees(body)
        pid = (msg.get(9) or [b""])[0]
        if pid:
            self.gezien.append(pid.decode("utf-8", "replace"))
        app_data: dict[str, str] = {}
        for kv in msg.get(7) or []:
            f = lees(kv)
            k = (f.get(1) or [b""])[0].decode("utf-8", "replace")
            v = (f.get(2) or [b""])[0].decode("utf-8", "replace")
            if k:
                app_data[k] = v
        if app_data:
            await self._bericht(app_data)
