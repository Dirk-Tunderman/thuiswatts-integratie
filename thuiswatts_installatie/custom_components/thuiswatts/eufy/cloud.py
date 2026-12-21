"""Talk to Eufy's v6 cloud: log in (captcha, e-mailed code), list the devices, register for push, fetch a picture.

Our own code (DIR-2207, P8), after the mega-yfue eufy-sdk (read only): src/transport/http/mega-client.ts, passport.ts,
media-download.ts, src/client/device-registry.ts. READ ONLY towards the devices: this module has no call that changes
anything on a camera, doorbell, lock, alarm or HomeBase. The only writes go to the account itself: the login and the
push token that makes Eufy send the house its own events.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import logging
import os
import random
import re
import time
from typing import Any
from urllib.parse import urlsplit

from aiohttp import ClientSession, ClientTimeout

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from . import crypto
from .p2p import lan_ip, lookup_servers
from .soort import batterij, laatst_gezien, soort_van

_LOGGER = logging.getLogger(__name__)

APP_NAME = "eufy_mega"
APP_VERSION = "6.0.41_26142"
OS_VERSION = "36"
TIMEOUT = ClientTimeout(total=20)
PHONE_MODELS = ("Pixel 7 Pro", "Pixel 8", "SM-G998B", "SM-S911B", "Redmi Note 12 Pro", "OnePlus 11", "CPH2451", "V2207", "M2201K6P")
CAPTCHA_NODIG, CAPTCHA_FOUT = 100032, 100033
GESCHOPT = 26084
SLEUTEL_OUD = 4404
SLEUTEL_UUR = 12 * 3600
MEDIA_HOST = re.compile(r"^security-app(?:-(?:eu|ie))?\.eufylife\.com$")
S3_HOST = re.compile(r"^zhixin-security-[a-z0-9]+(?:-[a-z0-9]+)*\.s3(?:\.[a-z]{2}(?:-[a-z0-9]+)+-\d)?\.amazonaws\.com$")
MEDIA_MAX = 10 * 1024 * 1024
TOKEN_WEG = re.compile(r"user_id is empty|invalid[^,]*\btoken\b|\btoken\b[^,]*(expired|error|not exist)|kicked|(?:\btoken\b|\bsession\b)[^,]*does not exist|unauthor", re.I)


def _type(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


class EufyFout(Exception):
    """A failure towards Eufy. `opnieuw`: the session is gone (another login took it, or it expired)."""

    def __init__(self, zin: str, *, code: int | None = None, status: int | None = None, opnieuw: bool = False) -> None:
        super().__init__(zin)
        self.zin = zin
        self.code = code
        self.status = status
        self.opnieuw = opnieuw


@dataclass
class LoginStap:
    soort: str  # ok, captcha, code, fout, opnieuw
    captcha: str | None = None
    fout: str | None = None


class EufyCloud:
    """One Eufy account for one house."""

    @staticmethod
    def nieuw_toestel() -> dict[str, str]:
        """The phone identity we show Eufy, made once per house and kept (a new one would ask for a new code)."""
        udid = os.urandom(8).hex()
        model = random.choice(PHONE_MODELS)  # noqa: S311 - not a secret, only a stable label
        build = random.choice(("TP1A", "TQ3A", "UP1A", "UQ1A", "AP1A", "AP2A"))  # noqa: S311
        ua = f"Dalvik/2.1.0 (Linux; U; Android {random.choice((13, 14, 15))}; {model} Build/{build}.{random.randint(220000, 299998)}.{random.randint(100, 999)})"  # noqa: S311
        return {"openudid": udid, "model": model, "ua": ua}

    def __init__(self, hass: HomeAssistant | None, toestel: dict[str, str], test_url: str | None = None, http: ClientSession | None = None) -> None:
        self._hass = hass
        self._http = http
        self.toestel = toestel
        self.test_url = test_url.rstrip("/") if test_url else None  # TEST ONLY: every host goes to the fake cloud
        self.land = "NL"
        self.regio = "eu-pr"
        self.bootstrap: str | None = None
        self.auth: dict[str, Any] | None = None  # user_id, account_user_id, token, verloopt
        self._sleutels: dict[str, dict[str, Any]] = {}  # per host family: share, ident, t
        self._ctype: dict[str, str] = {}
        self._captcha_id: str | None = None
        self.server_key_hex = crypto.SERVER_STATIC_PUBLIC_KEY_HEX
        self.p2p: dict[str, str] = {}  # station serial -> p2p_did, for the v1 pictures
        # DIR-2223: per serial what a P2P session needs from the cloud record (kept in memory only, never reported)
        self.p2p_info: dict[str, dict[str, Any]] = {}

    # ---- plumbing ----
    @property
    def http(self) -> ClientSession:
        if self._http is None:
            self._http = async_get_clientsession(self._hass)
        return self._http

    def url(self, host: str, path: str) -> str:
        return f"{self.test_url}/{host}{path}" if self.test_url else f"https://{host}{path}"

    def host(self, dienst: str) -> str:
        return f"app-{dienst}-{self.regio}.eufy.com"

    def eufylife_host(self) -> str:
        shard = self.regio.split("-")[0]
        return "security-app.eufylife.com" if shard == "us" else f"security-app-{shard}.eufylife.com"

    def _basis(self) -> dict[str, str]:
        t = self.toestel
        return {
            "app-name": APP_NAME, "app-version": APP_VERSION, "app_version": APP_VERSION, "os-type": "android", "os_type": "android",
            "os-version": OS_VERSION, "os_version": OS_VERSION, "phone-model": t["model"], "phone_model": t["model"], "model-type": "PHONE",
            "country": self.land, "ab_code": self.land, "openudid": t["openudid"], "language": "en", "test-flag": "false",
            "user-agent": "ktor-client", "accept": "application/json", "accept-charset": "UTF-8",
        }

    def _auth(self) -> dict[str, str]:
        if not self.auth:
            return {}
        return {"x-auth-token": self.auth["token"], "authorization": self.auth["token"],
                "gtoken": crypto.gtoken(self.auth.get("account_user_id") or self.auth["user_id"])}

    async def _json(self, method: str, url: str, **kw: Any) -> tuple[int, Any]:
        async with self.http.request(method, url, timeout=TIMEOUT, **kw) as resp:
            text = await resp.text()
            try:
                return resp.status, json.loads(text) if text else {}
            except ValueError:
                return resp.status, {}

    # ---- region and keys ----
    async def _regio(self) -> None:
        status, env = await self._json("POST", self.url("mega-us-pr.eufy.com", "/passport/estimate_domain"),
                                       json={"ab": self.land.lower(), "mode": 1}, headers=self._basis())
        d = (env or {}).get("data") or {}
        if status != 200 or not isinstance(d, dict):
            return
        domain = str(d.get("domain") or d.get("host") or d.get("server_secret_info") or "")
        blob = json.dumps(d)
        if "-eu-" in blob:
            self.regio = "eu-pr"
        elif "-us-" in blob:
            self.regio = "us-pr"
        self.bootstrap = domain if domain and not domain.startswith("mega-") and re.fullmatch(r"[a-z0-9.-]+\.eufy\.com", domain) else None
        if self.test_url and isinstance(d.get("_server_key"), str):
            self.server_key_hex = d["_server_key"]  # TEST ONLY: the fake cloud's own static key

    async def _sleutel(self, familie: str) -> dict[str, Any]:
        s = self._sleutels.get(familie)
        if s and time.time() - s["t"] < SLEUTEL_UUR:
            return s
        if familie == "mega":
            kx, host, pad = crypto.KeyExchange(crypto.MEGA_LOCAL_KEY_HEX), self.bootstrap or self.host("openapi"), "/openapi/oauth/key/exchange"
        else:
            kx, host, pad = crypto.KeyExchange(crypto.EUFYLIFE_LOCAL_KEY_HEX), self.eufylife_host(), "/v3/openapi/oauth/key/exchange"
        status, env = await self._json("POST", self.url(host, pad), json=kx.body,
                                       headers={**self._basis(), **kx.headers, **self._auth(), "content-type": "application/json"})
        data = (env or {}).get("data") or {}
        if status != 200 or (env or {}).get("code") != 0 or not isinstance(data, dict) or not data.get("server_public_key"):
            raise EufyFout("Eufy is nu niet bereikbaar.", status=status, code=(env or {}).get("code"))
        s = {"share": kx.finish(data["server_public_key"]), "ident": kx.key_ident, "t": time.time()}
        self._sleutels[familie] = s
        return s

    async def post(self, host: str, pad: str, body: Any = None, *, familie: str = "mega", authed: bool = True, opnieuw_sleutel: bool = True) -> Any:
        """A signed, encrypted call; returns the decrypted `data`. Raises EufyFout with Eufy's code."""
        s = await self._sleutel(familie)
        enc = crypto.enc_body(s["share"], body)
        eerst = self._ctype.get(host) or ("text/plain" if "/passport/" in pad or host.endswith("eufylife.com") else "application/json")
        for ctype in (eerst, "application/json" if eerst == "text/plain" else "text/plain"):
            headers = {**self._basis(), **crypto.signed_headers(s["share"], s["ident"], enc), "content-type": ctype}
            if authed:
                headers.update(self._auth())
            status, env = await self._json("POST", self.url(host, pad), data=enc, headers=headers)
            code = (env or {}).get("code")
            if (status == 403 and code == 4416) or code == 10000 or status == 400:
                continue
            self._ctype[host] = ctype
            break
        if (status == 463 or code == SLEUTEL_OUD) and opnieuw_sleutel:
            self._sleutels.pop(familie, None)
            return await self.post(host, pad, body, familie=familie, authed=authed, opnieuw_sleutel=False)
        data = (env or {}).get("data")
        if isinstance(data, str) and data:
            try:
                data = crypto.dec_body(s["share"], data)
            except (ValueError, KeyError):
                data = None
        if status == 200 and code == 0:
            return data
        msg = str((env or {}).get("msg") or "")
        weg = status == 401 and (code == GESCHOPT or bool(TOKEN_WEG.search(msg)))
        raise EufyFout(f"{pad} ({status}/{code})", code=code, status=status, opnieuw=weg)

    # ---- login ----
    async def login(self, email: str, wachtwoord: str, land: str, captcha: str | None = None) -> LoginStap:
        """Step 3 of the SDK's login. The password is sealed for Eufy here and not kept by this object."""
        if land != self.land or not self._sleutels:
            self.land = land
            await self._regio()
        pub, pw = crypto.enc_password(wachtwoord, self.server_key_hex)
        body: dict[str, Any] = {"email": email, "password": pw, "ab": land, "client_secret_info": {"public_key": pub}}
        if captcha is not None and self._captcha_id:
            body.update({"answer": captcha, "captcha_id": self._captcha_id, "verify_code": "", "login_id": ""})
        else:
            body.update({"answer": "", "captcha_id": "", "verify_code": "", "login_id": ""})
        return await self._login_ronde(body, verify=False)

    async def verifieer(self, email: str, wachtwoord: str, land: str, code: str) -> LoginStap:
        """The code Eufy mailed, with the limited token of the login before it."""
        pub, pw = crypto.enc_password(wachtwoord, self.server_key_hex)
        body = {"email": email, "password": pw, "ab": land, "client_secret_info": {"public_key": pub}, "verify_code": code, "login_id": ""}
        return await self._login_ronde(body, verify=True)

    async def _login_ronde(self, body: dict[str, Any], *, verify: bool) -> LoginStap:
        try:
            data = await self.post(self.host("passport"), "/passport/login", body, authed=bool(self.auth))
        except EufyFout as err:
            if err.code in (CAPTCHA_NODIG, CAPTCHA_FOUT):
                try:
                    c = await self.post(self.host("passport"), "/passport/generate/captcha", {}, authed=False)
                except EufyFout:
                    return LoginStap("fout", fout="Eufy vraagt een controle die nu niet lukt. Probeer het over een paar minuten opnieuw.")
                self._captcha_id = str((c or {}).get("captcha_id") or "") or None
                item = (c or {}).get("item")
                if not self._captcha_id or not isinstance(item, str) or not item.startswith("data:image/"):
                    return LoginStap("fout", fout="Eufy vraagt een controle die nu niet lukt. Probeer het over een paar minuten opnieuw.")
                return LoginStap("captcha", captcha=item, fout="Dat klopte niet, probeer het nog eens." if err.code == CAPTCHA_FOUT else None)
            if verify and err.status in (400, 401, 200):
                return LoginStap("code", fout="Die code klopte niet. Kijk in je mail en probeer het nog eens.")
            if err.status in (401, 200, 400, None) and err.code not in (None, 0):
                return LoginStap("fout", fout="Eufy weigert dit e-mailadres of wachtwoord. Klopt het land ook?")
            return LoginStap("fout", fout="Eufy is nu niet bereikbaar. Probeer het zo opnieuw.")
        d = data if isinstance(data, dict) else {}
        user_id = d.get("ap_cloud_user_id") or d.get("user_id") or d.get("userId")
        token = d.get("auth_token") or d.get("token")
        if not user_id or not token:
            return LoginStap("fout", fout="Eufy gaf geen sessie terug. Probeer het zo opnieuw.")
        self.auth = {"user_id": str(user_id), "account_user_id": str(d.get("user_id") or d.get("userId") or user_id), "token": str(token),
                     "verloopt": int(d.get("token_expires_at") or 0)}
        if (d.get("fa_info") or {}).get("info") and not verify:
            self._captcha_id = None
            try:
                await self.post(self.host("push"), "/app/sendmsg/verify_code", {"biz_type": 1004, "message_type": 2, "transaction": str(int(time.time() * 1000))})
            except EufyFout:
                return LoginStap("fout", fout="Eufy kon geen code mailen. Probeer het zo opnieuw.")
            return LoginStap("code")
        self._captcha_id = None
        self._sleutels.pop("mega", None)  # a new key with the token, so Eufy binds it to this login
        await self._sleutel("mega")
        return LoginStap("ok")

    def sessie(self) -> dict[str, Any]:
        """What the house keeps: Eufy's token and where it lives. Never the password."""
        return {"auth": self.auth, "land": self.land, "regio": self.regio, "bootstrap": self.bootstrap, "server_key": self.server_key_hex if self.test_url else None}

    def herstel(self, sessie: dict[str, Any]) -> None:
        self.auth = sessie.get("auth")
        self.land = sessie.get("land") or "NL"
        self.regio = sessie.get("regio") or "eu-pr"
        self.bootstrap = sessie.get("bootstrap")
        if self.test_url and sessie.get("server_key"):
            self.server_key_hex = sessie["server_key"]

    async def uitloggen(self) -> None:
        self.auth = None
        self._sleutels.clear()

    # ---- devices ----
    async def apparaten(self) -> list[dict[str, Any]]:
        if self.auth and self.auth.get("verloopt") and time.time() > self.auth["verloopt"] - 300:
            raise EufyFout("Je Eufy-sessie is verlopen. Log opnieuw in.", opnieuw=True)
        huizen = await self.post(self.host("house"), "/app/house/get_house_list", {})
        bodies: list[dict[str, Any]] = [{}] + [{"house_id": h["house_id"]} for h in (huizen or {}).get("house_infos") or [] if isinstance(h, dict) and h.get("house_id")]
        gezien: dict[str, dict[str, Any]] = {}
        for body in bodies:
            try:
                res = await self.post(self.host("house"), "/app/house/get_devs_list", body)
            except EufyFout as err:
                if err.opnieuw:
                    raise
                continue
            for raw in (res or {}).get("devices") or []:
                if isinstance(raw, dict) and isinstance(raw.get("device_sn"), str) and raw["device_sn"]:
                    gezien[raw["device_sn"]] = raw
        uit = []
        for sn, raw in gezien.items():
            ouder = raw.get("parent_sn") if isinstance(raw.get("parent_sn"), str) and raw.get("parent_sn") and raw.get("parent_sn") != sn else None
            station = ouder or (raw.get("station_sn") if isinstance(raw.get("station_sn"), str) and raw.get("station_sn") else None) or sn
            if isinstance(raw.get("p2p_did"), str) and raw["p2p_did"]:
                self.p2p[sn] = raw["p2p_did"]
            member = raw.get("member") if isinstance(raw.get("member"), dict) else {}
            conn = raw.get("app_conn") or raw.get("p2p_conn")
            self.p2p_info[sn] = {
                "did": raw["p2p_did"] if isinstance(raw.get("p2p_did"), str) and raw["p2p_did"] else None,
                "servers": lookup_servers(conn if isinstance(conn, str) else None),
                "lan": lan_ip(raw),
                "beheerder": member.get("admin_user_id") if isinstance(member.get("admin_user_id"), str) and member.get("admin_user_id") else None,
                "kanaal": raw["device_channel"] if isinstance(raw.get("device_channel"), int) else 0,
                "categorie": raw["category"] if isinstance(raw.get("category"), str) and raw["category"] else "eufy_security",
            }
            soort = soort_van(raw.get("device_type"), raw.get("device_model"))
            uit.append({
                "serial": sn, "naam": raw.get("device_name") or raw.get("device_alias_name") or raw.get("alias_name"),
                "model": raw.get("device_model"), "type": _type(raw.get("device_type")), "soort": soort,
                "batterij": batterij(raw, soort), "gezien": laatst_gezien(raw), "station": station if station != sn else None,
            })
        return uit

    def eigen_ids(self) -> set[str]:
        a = self.auth or {}
        return {str(v) for v in (a.get("user_id"), a.get("account_user_id")) if v}

    async def dsk_sleutels(self, stations: list[str]) -> dict[str, str]:
        """The DSK key per station, for the cloud lookup of a P2P session (DIR-2223). Read only: Eufy hands out the
        key the account may use; nothing on a device changes."""
        lijst = [{"invalid_dsk": "", "device_sn": sn, "category": (self.p2p_info.get(sn) or {}).get("categorie") or "eufy_security"} for sn in stations]
        res = await self.post(self.host("devicerelation"), "/app/devicerelation/get_dsk_keys",
                              {"device_dsks": lijst, "invalid_dsks": {sn: "" for sn in stations}, "station_sns": stations})
        uit: dict[str, str] = {}
        for k in (res or {}).get("device_dsks") or []:
            if isinstance(k, dict) and isinstance(k.get("device_sn"), str) and isinstance(k.get("dsk_key"), str) and k["dsk_key"]:
                uit[k["device_sn"]] = k["dsk_key"]
        return uit

    async def ciphers(self, cipher_id: int, beheerder: str, station: str) -> dict[str, str] | None:
        """The private keys of a station's cipher, for the level-2 key of a P2P session (DIR-2223). Read only."""
        res = await self.post(self.eufylife_host(), "/v3/app/cipher/get_ciphers",
                              {"cipher_ids": [cipher_id], "user_id": beheerder, "station_sn": station}, familie="eufylife")
        lijst = res if isinstance(res, list) else ((res or {}).get("ciphers") or (res or {}).get("data") or []) if isinstance(res, dict) else []
        kies = next((c for c in lijst if isinstance(c, dict) and _type(c.get("cipher_id")) == cipher_id), None)
        if kies is None or (not kies.get("ecc_private_key") and lijst and isinstance(lijst[0], dict) and lijst[0].get("ecc_private_key")):
            kies = lijst[0] if lijst and isinstance(lijst[0], dict) else kies
        if not kies:
            return None
        uit = {k: str(kies[v]) for k, v in (("ecc", "ecc_private_key"), ("rsa", "private_key")) if isinstance(kies.get(v), str) and kies[v]}
        return uit or None

    def p2p_van(self, serial: str, station: str | None) -> str | None:
        return self.p2p.get(station or "") or self.p2p.get(serial)

    # ---- push registration (the token comes from fcm.py) ----
    async def meld_push(self, token: str) -> None:
        await self.post(self.host("push"), "/app/push/register_push_token", {"is_notification_enable": True, "token": token, "voip_token": ""})
        for pad, body in (("/v1/apppush/register_push_token", {"is_notification_enable": True, "token": token, "transaction": str(int(time.time() * 1000))}),
                          ("/v1/app/review/app_push_check", {"app_type": "eufySecurity", "transaction": str(int(time.time() * 1000))})):
            try:
                await self.post(self.eufylife_host(), pad, body, familie="eufylife")
            except EufyFout as err:  # best effort, as in the SDK: the MCS socket receives anyway
                _LOGGER.debug("Thuiswatts Eufy push registration %s: %s", pad, err.zin)

    # ---- the picture of an event ----
    def media_toegestaan(self, url: str) -> bool:
        if self.test_url:
            return url.startswith(self.test_url + "/")
        p = urlsplit(url)
        return p.scheme == "https" and not p.username and not p.port and bool(MEDIA_HOST.match(p.hostname or ""))

    async def foto(self, url: str, serial: str, station: str | None) -> bytes | None:
        return (await self.foto_met_reden(url, serial, station))[0]

    async def foto_met_reden(self, url: str, serial: str, station: str | None) -> tuple[bytes | None, str]:
        """(JPEG, jpeg|v1|v2) or (None, why not); EufyFout for a refused or failed download (DIR-2223: the reason is logged)."""
        if not self.auth:
            return None, "niet-ingelogd"
        if not self.media_toegestaan(url):
            return None, "host-niet-toegestaan"
        headers = {"x-auth-token": self.auth["token"], "gtoken": crypto.gtoken(self.auth.get("account_user_id") or self.auth["user_id"]),
                   "app-name": APP_NAME, "model-type": "PHONE", "user-agent": self.toestel.get("ua") or "Dalvik/2.1.0"}
        async with self.http.get(url, headers=headers, allow_redirects=False, timeout=ClientTimeout(total=15)) as resp:
            if resp.status in (301, 302, 303, 307, 308):
                naar = resp.headers.get("Location", "")
                p = urlsplit(naar)
                if not (self.test_url and naar.startswith(self.test_url + "/")) and not (p.scheme == "https" and S3_HOST.match(p.hostname or "")):
                    return None, "doorverwijzing-niet-toegestaan"
                async with self.http.get(naar, allow_redirects=False, timeout=ClientTimeout(total=15)) as r2:
                    if r2.status != 200:
                        raise EufyFout("foto", status=r2.status)
                    data = await _lees_alles(r2)
            elif resp.status in (401, 403):
                raise EufyFout("foto geweigerd", status=resp.status, opnieuw=True)
            elif resp.status != 200:
                raise EufyFout("foto", status=resp.status)
            else:
                data = await _lees_alles(resp)
        if len(data) > MEDIA_MAX:
            return None, "te-groot"
        return crypto.picture_met_reden(data, self.p2p_van(serial, station))


async def _lees_alles(resp: Any) -> bytes:
    """The whole body, at most MEDIA_MAX + 1 bytes. content.read(n) gives only what is buffered so far (a cut photo)."""
    stukken: list[bytes] = []
    n = 0
    async for stuk in resp.content.iter_chunked(64 * 1024):
        stukken.append(stuk)
        n += len(stuk)
        if n > MEDIA_MAX:
            break
    return b"".join(stukken)


def ident_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]
