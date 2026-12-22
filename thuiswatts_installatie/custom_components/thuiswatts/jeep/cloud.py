"""The Jeep (Uconnect) cloud, read only (DIR-2250): log in, list the cars, read their state.

Our own code (P8). The route was read from py-uconnect (github.com/hass-uconnect/py-uconnect, commit 9e5297b8, read as
text on 22-12-2026, never installed or run): a Gigya login on Jeep's own login site, the token for an AWS Cognito
identity, and SigV4-signed reads of the vehicle API, as Jeep's web portal does. The API keys below are that portal's
public client keys (the same ones that project uses), not keys of ours; Stellantis can change them without notice.

What it never does: send anything to a car. There are only the three login POSTs and GETs of the vehicle list and the
status; no command, no PIN, no location, no doors. The password is used to log in and never appears in a URL or a log.
"""

from __future__ import annotations

from dataclasses import dataclass
import asyncio
import hashlib
import hmac
import json
import time
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit
import uuid

import aiohttp
from yarl import URL

LOGIN_URL = "https://login.jeep.com"
LOGIN_KEY = "3_ZvJpoiZQ4jT5ACwouBG5D1seGEntHGhlL0JYlZNtj95yERzqpH4fFyIewVMmmK7j"  # Jeep's web portal, public
TOKEN_URL = "https://authz.sdpr-01.fcagcv.com/v2/cognito/identity/token"
API_URL = "https://channels.sdpr-01.fcagcv.com"
API_KEY = "qLYupk65UU1tw2Ih1cJhs4izijgRDbir2UFHA3Je"  # the EU web portal's gateway key, public
COGNITO_URL = "https://cognito-identity.eu-west-1.amazonaws.com/"
REGION = "eu-west-1"
BRAND_CODE = "REST"  # the value the Jeep EU portal filters the vehicle list on
LOCALE = "de_de"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/126.0.0.0 Safari/537.36")  # the portal's keys expect its browser

GIGYA = {"targetEnv": "jssdk", "loginMode": "standard", "sdk": "js_latest", "authMode": "cookie", "sdkBuild": "12234", "format": "json"}
JWT_FIELDS = "profile.firstName,profile.lastName,profile.email,country,locale,data.disclaimerCodeGSDP"
TIMEOUT = aiohttp.ClientTimeout(total=30)
MARGE = 300  # seconds: credentials are renewed this long before they end

FOUT_INLOG = "Jeep herkent dit e-mailadres of wachtwoord niet."
FOUT_EXTRA = "Jeep vraagt een extra controle bij het inloggen. Log eerst een keer in bij de Jeep-app en probeer het opnieuw."
FOUT_CLOUD = "Jeep gaf geen antwoord. Probeer het later opnieuw."
# Gigya codes: a wrong login; an account that must first be verified, or confirm a second step or a captcha
_FOUTE_INLOG = {403042, 403043}
_EXTRA_STAP = {403101, 403102, 206001, 206002, 401020, 401021, 403041}


class JeepFout(Exception):
    """A step that did not work. soort: 'inlog' (the account), 'cloud' (Jeep's side or the line). zin: for the screen."""

    def __init__(self, soort: str, zin: str, status: int | None = None, code: Any = None) -> None:
        super().__init__(f"{soort} {status or ''} {code or ''}".strip())
        self.soort, self.zin, self.status, self.code = soort, zin, status, code


@dataclass(frozen=True)
class Sleutels:
    """Temporary AWS credentials, only in memory."""

    uid: str
    id: str
    geheim: str
    token: str
    tot: float


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def teken(method: str, url: str, headers: dict[str, str], body: bytes, key_id: str, geheim: str, token: str | None,
          region: str, service: str, nu: float | None = None) -> dict[str, str]:
    """AWS Signature Version 4: signs host and every x-amz-* header; returns the headers to add."""
    amz = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() if nu is None else nu))
    dag = amz[:8]
    delen = urlsplit(url)
    host = delen.hostname or ""
    if delen.port not in (None, 80, 443):
        host = f"{host}:{delen.port}"
    erbij = {"X-Amz-Date": amz}
    if token is not None:
        erbij["X-Amz-Security-Token"] = token
    getekend = {"host": host}
    for k, v in [*headers.items(), *erbij.items()]:
        if k.lower().startswith("x-amz-"):
            getekend[k.lower()] = " ".join(v.split())
    namen = ";".join(sorted(getekend))
    query = "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(parse_qsl(delen.query, keep_blank_values=True)))
    verzoek = "\n".join([method.upper(), quote(delen.path or "/", safe="/~"), query,
                         "".join(f"{k}:{getekend[k]}\n" for k in sorted(getekend)), namen, hashlib.sha256(body).hexdigest()])
    bereik = f"{dag}/{region}/{service}/aws4_request"
    te_tekenen = "\n".join(["AWS4-HMAC-SHA256", amz, bereik, hashlib.sha256(verzoek.encode()).hexdigest()])
    k = _hmac(f"AWS4{geheim}".encode(), dag)
    for stuk in (region, service, "aws4_request"):
        k = _hmac(k, stuk)
    erbij["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={key_id}/{bereik}, SignedHeaders={namen}, "
                              f"Signature={hmac.new(k, te_tekenen.encode(), hashlib.sha256).hexdigest()}")
    return erbij


def _json(tekst: str) -> Any:
    try:
        return json.loads(tekst)
    except ValueError:
        return None


class JeepCloud:
    """One account. `basis` (tests only) points every host at the fake cloud (tests/jeep_fake.py)."""

    def __init__(self, session: aiohttp.ClientSession, basis: str | None = None) -> None:
        self._s = session
        self._basis = basis.rstrip("/") if basis else None
        self._sleutels: Sleutels | None = None
        self._v: dict[str, str] = {}  # vin -> the status version that answered

    def _url(self, echt: str) -> str:
        if not self._basis:
            return echt
        return self._basis + urlsplit(echt).path

    async def _stuur(self, method: str, url: str, **kwargs: Any) -> tuple[int, Any]:
        try:
            # no redirects: the credentials only go to the host asked
            async with self._s.request(method, url, timeout=TIMEOUT, allow_redirects=False, **kwargs) as r:
                tekst = await r.text()
                if (cookies := kwargs.get("cookies")) is not None:
                    cookies.update({k: v.value for k, v in r.cookies.items()})
                return r.status, _json(tekst)
        except (aiohttp.ClientError, asyncio.TimeoutError) as err:
            raise JeepFout("cloud", FOUT_CLOUD, code=type(err).__name__) from None

    async def _gigya(self, method: str, call: str, waarden: dict[str, Any], cookies: dict[str, str]) -> dict[str, Any]:
        v = {k: str(x) for k, x in waarden.items()}
        # the POST carries the password or a session token in the body: a URL ends up in logs
        status, r = await self._stuur(method, self._url(f"{LOGIN_URL}/{call}"), headers={"User-Agent": USER_AGENT},
                                      cookies=cookies, **({"params": v} if method == "GET" else {"data": v}))
        if status != 200 or not isinstance(r, dict):
            raise JeepFout("cloud", FOUT_CLOUD, status=status)
        code = r.get("errorCode", 0)
        if r.get("statusCode") != 200 or code != 0:
            if code in _FOUTE_INLOG:
                raise JeepFout("inlog", FOUT_INLOG, code=code)
            if code in _EXTRA_STAP:
                raise JeepFout("inlog", FOUT_EXTRA, code=code)
            raise JeepFout("inlog", f"Jeep weigerde het inloggen (code {code}).", code=code)
        return r

    async def login(self, email: str, wachtwoord: str) -> None:
        """Gigya login, then the token exchange and Cognito's temporary credentials."""
        cookies: dict[str, str] = {}
        await self._gigya("GET", "accounts.webSdkBootstrap", {"apiKey": LOGIN_KEY}, cookies)
        r = await self._gigya("POST", "accounts.login", GIGYA | {
            "APIKey": LOGIN_KEY, "loginID": email, "password": wachtwoord, "sessionExpiration": 300,
            "include": "profile,data,emails,subscriptions,preferences"}, cookies)
        uid = r.get("UID")
        sessie = r.get("sessionInfo")
        login_token = sessie.get("login_token") if isinstance(sessie, dict) else None
        if not isinstance(uid, str) or not login_token:
            raise JeepFout("inlog", FOUT_EXTRA, code="geen-sessie")
        r = await self._gigya("POST", "accounts.getJWT", GIGYA | {"APIKey": LOGIN_KEY, "login_token": login_token, "fields": JWT_FIELDS}, cookies)
        jwt = r.get("id_token")
        if not isinstance(jwt, str):
            raise JeepFout("cloud", FOUT_CLOUD, code="geen-jwt")

        status, t = await self._stuur("POST", self._url(TOKEN_URL), headers=self._koppen(), json={"gigya_token": jwt})
        identiteit = t.get("IdentityId") if isinstance(t, dict) else None
        token = t.get("Token") if isinstance(t, dict) else None
        if status != 200 or not identiteit or not token:
            raise JeepFout("cloud", FOUT_CLOUD, status=status, code="token")  # the password was accepted by now

        status, c = await self._stuur("POST", self._url(COGNITO_URL), headers={
            "Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "AWSCognitoIdentityService.GetCredentialsForIdentity"},
            data=json.dumps({"IdentityId": identiteit, "Logins": {"cognito-identity.amazonaws.com": token}}).encode())
        try:
            k = c["Credentials"]
            self._sleutels = Sleutels(uid, k["AccessKeyId"], k["SecretKey"], k["SessionToken"], float(k["Expiration"]))
        except (KeyError, TypeError, ValueError):
            raise JeepFout("cloud", FOUT_CLOUD, status=status, code="cognito") from None

    def _koppen(self) -> dict[str, str]:
        return {"User-Agent": USER_AGENT, "Content-Type": "application/json", "x-clientapp-name": "CWP",
                "x-clientapp-version": "1.0", "x-originator-type": "web",
                "clientrequestid": uuid.uuid4().hex.upper()[:16], "x-api-key": API_KEY, "locale": LOCALE}

    def ingelogd(self) -> bool:
        return self._sleutels is not None and time.time() < self._sleutels.tot - MARGE

    async def _get(self, pad: str, query: dict[str, str] | None = None) -> Any:
        """A signed GET; `pad` holds {uid}. Returns the JSON object, or raises JeepFout with the status."""
        s = self._sleutels
        if s is None:
            raise JeepFout("cloud", FOUT_CLOUD, code="niet-ingelogd")
        url = URL(self._url(API_URL + pad.replace("{uid}", quote(s.uid, safe=""))))
        if query:
            url = url.with_query(query)
        koppen = self._koppen()
        koppen |= teken("GET", str(url), koppen, b"", s.id, s.geheim, s.token, REGION, "execute-api")
        status, r = await self._stuur("GET", url, headers=koppen)
        if status in (401, 403):
            self._sleutels = None  # the next round logs in again
        if status >= 400 or not isinstance(r, dict):
            raise JeepFout("cloud", FOUT_CLOUD, status=status)
        return r

    async def autos(self) -> list[dict[str, Any]]:
        r = await self._get("/v4/accounts/{uid}/vehicles/", {"stage": "ALL", "sdp": "ALL", "brand": BRAND_CODE})
        lijst = r.get("vehicles")
        if not isinstance(lijst, list):
            raise JeepFout("cloud", FOUT_CLOUD, code="geen-autos")
        return [a for a in lijst if isinstance(a, dict) and isinstance(a.get("vin"), str)]

    async def status(self, vin: str, cpcoop: bool = False) -> dict[str, Any]:
        """The last stored state of one car (nothing is asked of the car itself). v4 for CPCOOP cars, else v3; the
        other one when the first is not there; the old v2 (without trailing slash) completes a missing EV battery,
        as some electric cars report it only there."""
        v = quote(vin, safe="")
        eerst = self._v.get(vin) or ("v4" if cpcoop else "v3")
        volgorde = [eerst, "v3" if eerst == "v4" else "v4"]
        r: dict[str, Any] = {}
        for i, versie in enumerate(volgorde):
            try:
                r = await self._get(f"/{versie}/accounts/{{uid}}/vehicles/{v}/status/")
            except JeepFout as err:
                if err.status not in (400, 404, 502) or i == len(volgorde) - 1:
                    raise
                continue
            self._v[vin] = versie
            break
        if _soc(r) is None:
            try:
                oud = await self._get(f"/v2/accounts/{{uid}}/vehicles/{v}/status")
            except JeepFout as err:
                if err.status not in (400, 403, 404):
                    raise
                return r
            if _soc(oud) is not None:
                r = samen(r, oud)
        return r


def _soc(r: Any) -> Any:
    ev = r.get("evInfo") if isinstance(r, dict) else None
    batt = ev.get("battery") if isinstance(ev, dict) else None
    return batt.get("stateOfCharge") if isinstance(batt, dict) else None


def samen(eerst: dict[str, Any], v2: dict[str, Any]) -> dict[str, Any]:
    """The v3/v4 status completed with v2: the battery of v2, the rest of v3/v4 wins where both have it."""
    uit = dict(eerst)
    for sleutel, eerst_wint in (("vehicleInfo", True), ("evInfo", False)):
        a, b = eerst.get(sleutel), v2.get(sleutel)
        if isinstance(a, dict) and isinstance(b, dict):
            uit[sleutel] = {**b, **a} if eerst_wint else {**a, **b}
        elif isinstance(b, dict):
            uit[sleutel] = b
    tijden = [t for t in (eerst.get("timestamp"), v2.get("timestamp")) if isinstance(t, (int, float))]
    if tijden:
        uit["timestamp"] = max(tijden)
    return uit
