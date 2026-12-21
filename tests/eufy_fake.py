"""A fake Eufy cloud plus Google push, for tests only (DIR-2207). Not production code.

It speaks the real wire format our client speaks (eufy/crypto.py): the key exchange under the app's local keys, the
encrypted and signed bodies, the password sealed against a static server key (its own here, handed out in
estimate_domain as `_server_key`, which only a client in test mode reads), captcha and an e-mailed code, the device
list, the push token, Firebase installation, Android checkin and GCM register, and Google's MCS framing over plain TCP.
A ring is sent with POST /_fake/bel; the picture is a real JPEG behind the media host's path, plain or in the
"eufysecurity:" v1 wrapper. What the fake saw (logins, tokens, the push token, every password it decrypted) is at
GET /_fake/stand, so a test can prove the password reached Eufy and nothing else.

Run: <HA venv>/bin/python tests/eufy_fake.py --poort 5998 [--captcha] [--code] [--v1]
Every host is a path prefix: http://127.0.0.1:5998/<host>/<path>.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

from aiohttp import web
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components" / "thuiswatts" / "eufy"))
import crypto  # noqa: E402  (the module alone: no Home Assistant needed)
import fcm  # noqa: E402

EMAIL, WACHTWOORD = "tweede.account@voorbeeld.nl", "Geheim-Eufy-2207!"
CAPTCHA_ANTWOORD, CODE = "AB12", "123456"


def jpeg(tekst: str, kleur: tuple[int, int, int]) -> bytes:
    """A real JPEG with a few words on it (Pillow is in the HA venv; only the fake uses it)."""
    from PIL import Image, ImageDraw  # noqa: PLC0415

    img = Image.new("RGB", (640, 480), kleur)
    d = ImageDraw.Draw(img)
    d.rectangle((40, 300, 600, 440), fill=(20, 24, 32))
    d.text((60, 330), tekst, fill=(255, 255, 255))
    d.ellipse((260, 90, 380, 210), fill=(230, 200, 170))
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=80)
    return buf.getvalue()


def v1_wrap(data: bytes, serial: str, p2p_did: str) -> bytes:
    code = "AB12345678"
    key = crypto.image_key(serial, p2p_did, code)
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # noqa: S305 - mirrors Eufy's own wrapper
    head = e.update(data[:256]) + e.finalize()
    return b"eufysecurity:" + serial.encode() + b":" + code.encode() + b":" + head + data[256:]


class Nep:
    def __init__(self, captcha: bool, code: bool, v1: bool) -> None:
        self.server_priv = ec.generate_private_key(ec.SECP256R1())
        self.sleutels: dict[str, str] = {}  # key ident -> share key hex
        self.captcha_nodig = captcha
        self.code_nodig = code
        self.v1 = v1
        self.tokens: dict[str, dict[str, Any]] = {}  # token -> {user, beperkt}
        self.stand: dict[str, Any] = {"logins": 0, "wachtwoorden": [], "push_token": None, "eufylife": 0, "checkin": 0, "mcs_logins": 0, "fotos": 0, "geweigerd": 0}
        self.mcs_poort = 0
        self.schrijvers: list[asyncio.StreamWriter] = []
        self.fotos: dict[str, bytes] = {}
        self.base = ""
        self.station = None  # DIR-2223: the stand-in P2P station behind Voordeur (eufy_station.py), with --station-poort
        self.station_ip: str | None = None

    # ---- wire helpers ----
    def ok(self, share: str | None, data: Any) -> web.Response:
        return web.json_response({"code": 0, "msg": "ok", "data": crypto.enc_body(share, data) if share else data})

    def fout(self, status: int, code: int, msg: str) -> web.Response:
        return web.json_response({"code": code, "msg": msg, "data": None}, status=status)

    async def kx(self, request: web.Request, local_hex: str) -> web.Response:
        body = await request.json()
        enc = body["client_public_key"]
        h = request.headers
        verwacht = hmac.new(local_hex.encode(), f"{h['x-request-ts']}+{h['x-request-once']}+{enc}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(verwacht, h.get("x-signature", "")):
            return self.fout(403, 4416, "signature")
        client_hex = crypto.unwrap(bytes.fromhex(local_hex), enc).decode()
        priv = ec.generate_private_key(ec.SECP256R1())
        share = crypto.ecdh_secret(priv, client_hex).hex().rjust(64, "0")[:32]
        self.sleutels[h["x-key-ident"]] = share
        return web.json_response({"code": 0, "data": {"server_public_key": crypto.wrap(bytes.fromhex(local_hex), crypto.pub_hex(priv).encode())}})

    async def ontsleutel(self, request: web.Request) -> tuple[str, Any] | web.Response:
        h = request.headers
        share = self.sleutels.get(h.get("x-key-ident", ""))
        if not share:
            return self.fout(463, 4404, "get identity error")
        enc = await request.text()
        if not hmac.compare_digest(crypto.sign(share, h["x-request-ts"], h["x-request-once"], enc or None), h.get("x-signature", "")):
            return self.fout(403, 4416, "signature")
        return share, crypto.dec_body(share, enc) if enc else {}

    def gebruiker(self, request: web.Request, *, beperkt_mag: bool = False) -> dict[str, Any] | None:
        t = self.tokens.get(request.headers.get("x-auth-token", ""))
        if not t or (t["beperkt"] and not beperkt_mag):
            return None
        if request.headers.get("gtoken") != hashlib.md5(t["user"].encode()).hexdigest():  # noqa: S324
            return None
        return t

    # ---- routes ----
    async def alles(self, request: web.Request) -> web.StreamResponse:
        host, pad = request.match_info["host"], "/" + request.match_info["pad"]
        if pad == "/passport/estimate_domain":
            return web.json_response({"code": 0, "data": {"domain": "mega-eu-pr.eufy.com", "_server_key": crypto.pub_hex(self.server_priv)}})
        if pad == "/openapi/oauth/key/exchange":
            return await self.kx(request, crypto.MEGA_LOCAL_KEY_HEX)
        if pad == "/v3/openapi/oauth/key/exchange":
            return await self.kx(request, crypto.EUFYLIFE_LOCAL_KEY_HEX)
        if host == "firebaseinstallations.googleapis.com":
            return web.json_response({"refreshToken": "r", "authToken": {"token": "fis-token"}})
        if host == "android.clients.google.com" and pad == "/checkin":
            self.stand["checkin"] += 1
            antwoord = bytes([7 << 3 | 1]) + (4242424242).to_bytes(8, "little") + bytes([8 << 3 | 1]) + (987654321).to_bytes(8, "little")
            return web.Response(body=antwoord, content_type="application/x-protobuf")
        if host == "android.clients.google.com" and pad == "/c2dm/register3":
            return web.Response(text="token=nep-fcm-token-2207")
        if pad.startswith("/media/"):
            t = self.tokens.get(request.headers.get("x-auth-token", ""))
            if not t or t["beperkt"]:
                return web.Response(status=401)
            data = self.fotos.get(pad.removeprefix("/media/"))
            if data is None:
                return web.Response(status=404)
            self.stand["fotos"] += 1
            return web.Response(body=data, content_type="image/jpeg")
        r = await self.ontsleutel(request)
        if isinstance(r, web.Response):
            return r
        share, body = r
        if pad == "/passport/login":
            return self.login(request, share, body)
        if pad == "/passport/generate/captcha":
            png = base64.b64encode(io.BytesIO(jpeg("AB12", (240, 240, 240))).getvalue()).decode()
            return self.ok(share, {"captcha_id": "nep-captcha", "item": f"data:image/jpeg;base64,{png}"})
        if pad == "/app/sendmsg/verify_code":
            if not self.gebruiker(request, beperkt_mag=True):
                return self.fout(401, 26084, "token does not exist")
            return self.ok(share, {})
        t = self.gebruiker(request)
        if not t:
            self.stand["geweigerd"] += 1
            return self.fout(401, 26084, "token does not exist because it was kicked out")
        if pad == "/app/house/get_house_list":
            return self.ok(share, {"house_infos": [{"house_id": "nep-huis"}]})
        if pad == "/app/house/get_devs_list":
            return self.ok(share, {"devices": self.apparaten()})
        if pad == "/app/devicerelation/get_dsk_keys":  # DIR-2223: read only, the key of a P2P lookup
            self.stand["dsk"] = self.stand.get("dsk", 0) + 1
            return self.ok(share, {"device_dsks": [{"device_sn": sn, "dsk_key": "NEPDSK0123456789"} for sn in body.get("station_sns") or []]})
        if pad == "/v3/app/cipher/get_ciphers":  # DIR-2223: the station's level-2 key, for the owner's id only
            self.stand["ciphers"] = self.stand.get("ciphers", 0) + 1
            if self.station is None or body.get("user_id") != "nep-beheerder" or 7 not in (body.get("cipher_ids") or []):
                return self.ok(share, [])
            return self.ok(share, [{"cipher_id": 7, "ecc_private_key": self.station.ecc_hex()}])
        if pad == "/app/push/register_push_token":
            self.stand["push_token"] = body.get("token")
            return self.ok(share, {})
        if host.endswith("eufylife.com"):
            self.stand["eufylife"] += 1
            return self.ok(share, {})
        return self.fout(404, 404, "unknown")

    def login(self, request: web.Request, share: str, body: dict[str, Any]) -> web.Response:
        self.stand["logins"] += 1
        pub = body["client_secret_info"]["public_key"]
        secret = crypto.ecdh_secret(self.server_priv, pub)
        wachtwoord = crypto.aes_cbc_dec(secret, secret[:16], base64.b64decode(body["password"])).decode()
        self.stand["wachtwoorden"].append(hashlib.sha256(wachtwoord.encode()).hexdigest()[:12])
        if body.get("email") != EMAIL or wachtwoord != WACHTWOORD:
            return self.fout(200, 26006, "account or password error")
        if self.captcha_nodig and body.get("verify_code", "") == "":
            if body.get("captcha_id") != "nep-captcha":
                return self.fout(200, 100032, "need captcha")
            if body.get("answer") != CAPTCHA_ANTWOORD:
                return self.fout(200, 100033, "captcha error")
            self.captcha_nodig = False
        if body.get("verify_code"):
            t = self.tokens.get(request.headers.get("x-auth-token", ""))
            if not t or body["verify_code"] != CODE:
                return self.fout(200, 26052, "verify code error")
            self.code_nodig = False
        token = os.urandom(12).hex()
        beperkt = self.code_nodig
        self.tokens[token] = {"user": "nep-gebruiker-1", "beperkt": beperkt}
        return self.ok(share, {"user_id": "nep-gebruiker-1", "auth_token": token, "token_expires_at": int(time.time()) + 30 * 86400,
                               "fa_info": {"info": "2fa" if beperkt else ""}})

    def apparaten(self) -> list[dict[str, Any]]:
        nu = int(time.time())
        return [
            {"device_sn": "T8030P23NEP00001", "device_name": "HomeBase", "device_model": "T8030", "device_type": 18, "p2p_did": "EUFYNEP-123456-ABCDE",
             "params": [{"param_type": 1131, "param_value": "1", "update_time": nu - 60}]},
            {"device_sn": "T8214P10NEP00002", "device_name": "Voordeur", "device_model": "T8214", "device_type": 94, "station_sn": "T8214P10NEP00002",
             "p2p_did": "EUFYNEP-654321-FGHIJ", "member": {"admin_user_id": "nep-beheerder"},  # shared with us by its owner
             "params": [{"param_type": 1101, "param_value": 87, "update_time": nu - 120},
                        *([{"param_type": 1176, "param_value": self.station_ip, "update_time": nu - 30}] if self.station_ip else [])]},
            {"device_sn": "T8160P11NEP00003", "device_name": "Oprit", "device_model": "T8160", "device_type": 19, "parent_sn": "T8030P23NEP00001",
             "params": [{"param_type": 1101, "param_value": 64, "update_time": nu - 3 * 86400}]},
            {"device_sn": "T8520P00NEP00004", "device_name": "Achterdeur", "device_model": "T8520", "device_type": 51,
             "params": [{"param_type": 1101, "param_value": 70, "update_time": nu - 300}]},
            # every other kind an account can hold (DIR-2207, Dirk 20-12: each one shows, an unknown one too)
            {"device_sn": "T8910P00NEP00005", "device_name": "Bewegingsmelder gang", "device_model": "T8910", "device_type": 10, "parent_sn": "T8030P23NEP00001",
             "params": [{"param_type": 1101, "param_value": 30, "update_time": nu - 200}]},
            {"device_sn": "T8900P00NEP00006", "device_name": "Raam keuken", "device_model": "T8900", "device_type": 2, "parent_sn": "T8030P23NEP00001",
             "params": [{"param_type": 1101, "param_value": 0, "update_time": nu - 400}]},
            {"device_sn": "T8960P00NEP00007", "device_name": "Keypad", "device_model": "T8960", "device_type": 11, "parent_sn": "T8030P23NEP00001",
             "params": [{"param_type": 1101, "param_value": 90, "update_time": nu - 500}]},
            {"device_sn": "T8400P00NEP00008", "device_name": None, "device_model": "T8400", "device_type": 30, "p2p_did": "EUFYNEP-111111-KLMNO",
             "params": [{"param_type": 1101, "param_value": 100, "update_time": nu - 60}]},
            {"device_sn": "T8422P00NEP00009", "device_name": "Schijnwerper tuin", "device_model": "T8422", "device_type": 37,
             "params": [{"param_type": 1131, "param_value": "1", "update_time": nu - 90}]},
            {"device_sn": "T2261P00NEP00010", "device_alias_name": "Robot", "device_model": "T2261", "device_type": 0, "category": "eufy_home",
             "params": []},
            {"device_sn": "T9999P00NEP00011", "device_name": "Nieuw ding", "device_model": "T9999", "device_type": 99999,
             "params": [{"param_type": 1101, "param_value": 55, "update_time": nu - 100}]},
        ]

    async def bel(self, request: web.Request) -> web.Response:
        b = await request.json() if request.can_read_body else {}
        serial = b.get("serial", "T8214P10NEP00002")
        code = int(b.get("code", 3103))
        foto_id = os.urandom(6).hex()
        data = jpeg(b.get("tekst", "Voordeur - er staat iemand"), (60, 110, 170))
        self.fotos[foto_id] = v1_wrap(data, serial, "EUFYNEP-654321-FGHIJ") if self.v1 else data
        payload = {"device_sn": serial, "station_sn": serial, "event_type": code, "event_time": int(time.time()),
                   "pic_url": f"{self.base}/security-app-eu.eufylife.com/media/{foto_id}", "unique_id": foto_id}
        app = {"type": "3", "device_sn": serial, "payload": base64.b64encode(json.dumps({"payload": payload}).encode() + b"\x00").decode()}
        msg = b"".join(fcm.veld(7, fcm.veld(1, k) + fcm.veld(2, v)) for k, v in app.items()) + fcm.veld(9, f"pid-{foto_id}")
        n = 0
        for w in list(self.schrijvers):
            try:
                for _ in range(2):  # Eufy sends a ring twice; the client keeps one
                    w.write(bytes([fcm.TAG_DATA]) + fcm.varint(len(msg)) + msg)
                await w.drain()
                n += 1
            except (ConnectionError, RuntimeError):
                self.schrijvers.remove(w)
        return web.json_response({"verstuurd": n, "foto": foto_id})

    async def schop(self, request: web.Request) -> web.Response:
        self.tokens.clear()
        return web.json_response({"ok": True})

    async def mcs(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            kop = await reader.readexactly(2)
            if kop[0] != fcm.MCS_VERSION or kop[1] != fcm.TAG_LOGIN:
                return
            n = shift = 0
            while True:
                b = (await reader.readexactly(1))[0]
                n |= (b & 0x7F) << shift
                if not b & 0x80:
                    break
                shift += 7
            login = fcm.lees(await reader.readexactly(n))
            if (login.get(5) or [b""])[0] != b"987654321":
                return
            self.stand["mcs_logins"] += 1
            antwoord = fcm.veld(1, "ok")
            writer.write(bytes([fcm.MCS_VERSION, fcm.TAG_LOGIN_ANTWOORD]) + fcm.varint(len(antwoord)) + antwoord)
            await writer.drain()
            self.schrijvers.append(writer)
            while await reader.read(64):
                pass
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if writer in self.schrijvers:
                self.schrijvers.remove(writer)
            writer.close()


async def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--poort", type=int, default=5998)
    p.add_argument("--captcha", action="store_true")
    p.add_argument("--code", action="store_true")
    p.add_argument("--v1", action="store_true")
    p.add_argument("--extern", help="the base URL the house uses for this fake (pictures are given under it)")
    p.add_argument("--station-poort", type=int, default=0, help="DIR-2223: a P2P station behind Voordeur on this UDP port")
    p.add_argument("--station-ip", help="the address the house reaches this Mac on (host.containers.internal)")
    a = p.parse_args()
    nep = Nep(a.captcha, a.code, a.v1)
    if a.station_poort:
        from eufy_station import FakeStation, test_video  # noqa: PLC0415

        nep.station = FakeStation(test_video("h264", 60), level2="ecc", herhaal=True, fps=15, serial="T8214P10NEP00002", did="EUFYNEP-654321-FGHIJ")
        await nep.station.open(host="127.0.0.1", poort=a.station_poort, een_socket=True)
        nep.station_ip = a.station_ip
        app_stand = nep.stand
        app_stand["station"] = True
    nep.base = (a.extern or f"http://127.0.0.1:{a.poort}").rstrip("/")
    mcs = await asyncio.start_server(nep.mcs, "127.0.0.1", 0)  # a container reaches it through host.containers.internal
    nep.mcs_poort = mcs.sockets[0].getsockname()[1]
    app = web.Application(client_max_size=1024 * 1024)
    app.router.add_get("/_fake/mcs", lambda r: web.json_response({"poort": nep.mcs_poort}))
    app.router.add_get("/_fake/stand", lambda r: web.json_response({**nep.stand, "mcs_open": len(nep.schrijvers),
                                                                    **({"p2p": {"start": nep.station.start_json is not None, "keepalives": nep.station.keepalives,
                                                                                "stops": nep.station.stops, "commands": sorted(set(nep.station.commands)), "vseq": nep.station.vseq}}
                                                                       if nep.station else {})}))
    app.router.add_post("/_fake/bel", nep.bel)
    app.router.add_post("/_fake/schop", nep.schop)
    app.router.add_route("*", "/{host}/{pad:.*}", nep.alles)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", a.poort).start()
    print(f"eufy-nep op {nep.base} (mcs {nep.mcs_poort})", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
