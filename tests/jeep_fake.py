"""A stand-in for Jeep's cloud (DIR-2250): the login site, the token exchange, Cognito and the vehicle API, on one port.

    python tests/jeep_fake.py --poort 5997            (needs aiohttp; the HA venv has it)

Every value is invented. It records each request (method and path), so a test can prove nothing but the three logins and
GETs ever happens. /_fake/stand shows it; /_fake/zet changes the mood: {"wachtwoord": "nieuw"}, {"stuk": true} (the
vehicle API answers 502), {"accu": 80}, {"extra": true} (Jeep asks a second step).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from typing import Any

from aiohttp import web

EMAIL = "bewoner@voorbeeld.nl"
WACHTWOORD = "test-wachtwoord-2250"
UID = "0123456789abcdef0123456789abcdef"
VIN = "ZACNJE000NEPAUTO01"
BIJNAAM = "XX-123-Y"  # the plate as nickname: it must never leave the house
API_KEY = "qLYupk65UU1tw2Ih1cJhs4izijgRDbir2UFHA3Je"

AUTOS = {"userid": UID, "version": 1, "vehicles": [{
    "vin": VIN, "nickname": BIJNAAM, "make": "JEEP", "model": "M6", "modelDescription": "Compass 4xe", "year": 2022,
    "fuelType": "H", "market": "NL", "sdp": "IGNITE", "services": [{"service": "VF", "serviceEnabled": True, "vehicleCapable": True}],
}]}


def status(accu: float) -> dict[str, Any]:
    t = int(time.time() * 1000) - 7 * 60_000
    return {
        "timestamp": t,
        "vehicleInfo": {
            "fuel": {"distanceToEmpty": {"unit": "km", "value": "412"}, "fuelAmountLevel": 61},
            "odometer": {"odometer": {"unit": "km", "value": "38412"}},
        },
        "evInfo": {"battery": {"chargingLevel": "LEVEL_2", "chargingStatus": "CHARGING", "distanceToEmpty": {"unit": "km", "value": "34"},
                               "plugInStatus": True, "stateOfCharge": accu, "timeToFullyChargeL1": -1, "timeToFullyChargeL2": 55,
                               "timeToFullyChargeL3": -1}, "timestamp": t},
    }


class Nep:
    def __init__(self) -> None:
        self.wachtwoord = WACHTWOORD
        self.stuk = False
        self.extra = False
        self.accu = 72.0
        self.verzoeken: list[str] = []
        self.logins = 0
        self.pogingen = 0

    def gigya(self, data: dict[str, Any], code: int = 0, fout: str = "") -> web.Response:
        return web.json_response({"statusCode": 200 if not code else 403, "errorCode": code, "errorMessage": fout, **data})

    async def alles(self, request: web.Request) -> web.StreamResponse:
        pad = request.path
        if pad == "/_fake/stand":
            return web.json_response({"verzoeken": self.verzoeken, "logins": self.logins, "pogingen": self.pogingen})
        if pad == "/_fake/zet":
            body = await request.json()
            for k in ("wachtwoord", "stuk", "extra", "accu"):
                if k in body:
                    setattr(self, k, body[k])
            return web.json_response({"ok": True})
        self.verzoeken.append(f"{request.method} {pad}")
        if pad == "/accounts.webSdkBootstrap":
            r = self.gigya({})
            r.set_cookie("gmid", "nep-gmid")
            return r
        if pad == "/accounts.login":
            self.pogingen += 1
            d = await request.post()
            if request.query_string or request.cookies.get("gmid") != "nep-gmid":
                return self.gigya({}, 400006, "no cookie or a password in the URL")
            if d.get("loginID") != EMAIL or d.get("password") != self.wachtwoord:
                return self.gigya({}, 403042, "Invalid LoginID")
            if self.extra:
                return self.gigya({}, 403101, "Account pending TFA verification")
            self.logins += 1
            return self.gigya({"UID": UID, "sessionInfo": {"login_token": "nep-login"}})
        if pad == "/accounts.getJWT":
            d = await request.post()
            return self.gigya({"id_token": "nep-jwt"} if d.get("login_token") == "nep-login" else {}, 0)
        if pad == "/v2/cognito/identity/token":
            body = await request.json()
            if body.get("gigya_token") != "nep-jwt" or request.headers.get("x-api-key") != API_KEY:
                return web.json_response({"message": "no"}, status=403)
            return web.json_response({"IdentityId": "eu-west-1:nep", "Token": "nep-openid"})
        if pad == "/" and request.headers.get("X-Amz-Target", "").endswith("GetCredentialsForIdentity"):
            body = json.loads(await request.text())  # AWS posts application/x-amz-json-1.1
            if body.get("Logins", {}).get("cognito-identity.amazonaws.com") != "nep-openid":
                return web.json_response({"message": "no"}, status=400)
            return web.json_response({"Credentials": {"AccessKeyId": "ASIANEP", "SecretKey": "nep-geheim", "SessionToken": "nep-sessie",
                                                      "Expiration": time.time() + 3600}})
        auth = request.headers.get("Authorization", "")
        if request.method != "GET" or not auth.startswith("AWS4-HMAC-SHA256 Credential=ASIANEP/") or request.headers.get("X-Amz-Security-Token") != "nep-sessie":
            return web.json_response({"message": "Forbidden"}, status=403)
        if pad == f"/v4/accounts/{UID}/vehicles/":
            return web.json_response(AUTOS)
        if self.stuk:
            return web.json_response({"message": "Bad gateway"}, status=502)
        if pad == f"/v3/accounts/{UID}/vehicles/{VIN}/status/":
            return web.json_response(status(self.accu))
        return web.json_response({"message": "Not found"}, status=404)


async def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--poort", type=int, default=5997)
    p.add_argument("--host", default="127.0.0.1")
    a = p.parse_args()
    app = web.Application()
    nep = Nep()
    app.router.add_route("*", "/{pad:.*}", nep.alles)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, a.host, a.poort).start()
    print(f"jeep-nep op {a.host}:{a.poort}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
