"""Jeep in our integration, headless (DIR-2250): the signing, the reading of the answers, the whole route of the client
against a fake Jeep cloud (tests/jeep_fake.py) and the house's manager on a bare Home Assistant. Run with the HA venv python.

The fake is ours, so this is preparation: a real Jeep login and a real car stay open until Frans's account walks it."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))
sys.path.insert(0, str(ROOT / "tests"))

from aiohttp import ClientSession, DummyCookieJar  # noqa: E402

import jeep_fake  # noqa: E402
from thuiswatts.eufy import envelop  # noqa: E402
from thuiswatts.jeep import cloud, lees  # noqa: E402
from thuiswatts.jeep.manager import INFO, JeepManager  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, ok: bool, extra: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  ok  {name}")
    else:
        FAIL += 1
        print(f"FAIL  {name}  {extra}")


def test_teken() -> None:
    print("signing (AWS's own get-vanilla example)")
    nu = 1440938160  # 2015-08-30T12:36:00Z
    h = cloud.teken("GET", "https://example.amazonaws.com/", {}, b"", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                    None, "us-east-1", "service", nu=nu)
    check("AWS's signature comes out", h["Authorization"] == "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
          "SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31", h["Authorization"])


def test_node_seals() -> None:
    """The app's own sluit() with the Jeep label (app/src/home/eufy.js, WebCrypto in Node) seals; the house opens it."""
    print("envelope across languages")
    app = os.environ.get("THUISWATTS_APP")
    if not app:
        print("  --  skipped (set THUISWATTS_APP to the smart-home checkout)")
        return
    key = envelop.nieuwe_sleutel()
    script = (f"Promise.all([import('{app}/app/src/home/eufy.js'), import('{app}/app/src/instellingen/jeep.js')]).then(async ([h, j]) => "
              "{ console.log(JSON.stringify(await h.sluit(process.argv[1], {email:'w@x.nl', wachtwoord:'Geheim é ü 2250!'}, { info: j.INFO }))); })")
    out = subprocess.run(["node", "-e", script, envelop.publiek(key)], capture_output=True, text=True, timeout=30, check=False)
    try:
        data = envelop.open_envelop(key, json.loads(out.stdout), info=INFO)
        check("node-sealed Jeep login opens in the house", data.get("wachtwoord") == "Geheim é ü 2250!" and data.get("email") == "w@x.nl")
    except Exception as err:  # noqa: BLE001
        check("node-sealed Jeep login opens in the house", False, f"{type(err).__name__} {out.stderr[-300:]}")


def test_lees() -> None:
    print("reading the answers")
    v = jeep_fake.AUTOS["vehicles"][0]
    a = lees.auto(v, jeep_fake.status(72.0))
    tekst = json.dumps(a)
    check("battery, ranges, fuel, odometer, plug and charging", a["accu"] == 72 and a["bereik"] == {"waarde": 34, "eenheid": "km"}
          and a["brandstof"] == 61 and a["bereik_brandstof"] == {"waarde": 412, "eenheid": "km"}
          and a["km"] == {"waarde": 38412, "eenheid": "km"} and a["laadt"] is True and a["stekker"] is True and a["vol_min"] == 55, tekst)
    check("with the time of the state itself", a["t"].endswith("Z") and abs(time.time() - 7 * 60 - time.mktime(time.strptime(a["t"], "%Y-%m-%dT%H:%M:%SZ")) + time.timezone) < 120, a.get("t"))
    check("never the VIN, the nickname or the plate", jeep_fake.VIN not in tekst and jeep_fake.BIJNAAM not in tekst, tekst)
    leeg = lees.auto(v, {"evInfo": {"battery": {"stateOfCharge": "null", "chargingStatus": "NA", "timeToFullyChargeL2": -1}},
                         "vehicleInfo": {"fuel": {"distanceToEmpty": {"unit": "km", "value": None}, "fuelAmountLevel": None}}})
    check("what the car does not give is not there", set(leeg) == {"id", "naam", "jaar"}, str(leeg))
    s = cloud.samen({"timestamp": 2, "vehicleInfo": {"a": 1}, "evInfo": {"battery": {}}},
                    {"timestamp": 3, "vehicleInfo": {"a": 9, "b": 2}, "evInfo": {"battery": {"stateOfCharge": 5}}})
    check("the old v2 completes the battery, v3 wins for the rest", s["vehicleInfo"] == {"a": 1, "b": 2} and s["evInfo"]["battery"] == {"stateOfCharge": 5} and s["timestamp"] == 3, str(s))


async def start_fake(poort: int) -> subprocess.Popen:
    proc = subprocess.Popen([sys.executable, str(ROOT / "tests" / "jeep_fake.py"), "--poort", str(poort)], stdout=subprocess.PIPE, text=True)
    regel = await asyncio.get_running_loop().run_in_executor(None, proc.stdout.readline)
    if "jeep-nep" not in regel:
        raise RuntimeError("fake did not start")
    return proc


async def zet(http: ClientSession, base: str, **wat) -> None:
    async with http.post(f"{base}/_fake/zet", json=wat):
        pass


async def stand(http: ClientSession, base: str) -> dict:
    async with http.get(f"{base}/_fake/stand") as r:
        return await r.json()


def alleen_lezen(verzoeken: list[str]) -> list[str]:
    """Every request that is not a login step or a GET of the list or a status."""
    login = {"GET /accounts.webSdkBootstrap", "POST /accounts.login", "POST /accounts.getJWT", "POST /v2/cognito/identity/token", "POST /"}
    return [v for v in verzoeken if v not in login and not (v.startswith("GET /v") and (v.endswith("/vehicles/") or v.rstrip("/").endswith("/status")))]


async def test_cloud(base: str) -> None:
    print("the client against the fake Jeep cloud")
    async with ClientSession(cookie_jar=DummyCookieJar()) as http:
        c = cloud.JeepCloud(http, base)
        try:
            await c.login(jeep_fake.EMAIL, "fout-wachtwoord")
            check("a wrong password is refused", False)
        except cloud.JeepFout as err:
            check("a wrong password is refused with a Dutch sentence", err.soort == "inlog" and "wachtwoord" in err.zin, err.zin)
        await zet(http, base, extra=True)
        try:
            await c.login(jeep_fake.EMAIL, jeep_fake.WACHTWOORD)
            check("a second step is named", False)
        except cloud.JeepFout as err:
            check("a second step Jeep asks is named", err.soort == "inlog" and "Jeep-app" in err.zin, err.zin)
        await zet(http, base, extra=False)
        await c.login(jeep_fake.EMAIL, jeep_fake.WACHTWOORD)
        check("the right password logs in", c.ingelogd())
        autos = await c.autos()
        check("the car is listed", [a["vin"] for a in autos] == [jeep_fake.VIN])
        s = await c.status(autos[0]["vin"])
        check("its state is read", s["evInfo"]["battery"]["stateOfCharge"] == 72.0)
        await zet(http, base, stuk=True)
        try:
            await c.status(autos[0]["vin"])
            check("a broken API is a cloud fault", False)
        except cloud.JeepFout as err:
            check("a broken API is a cloud fault, not the password", err.soort == "cloud", str(err))
        await zet(http, base, stuk=False)
        check("only logins and reads were sent", alleen_lezen((await stand(http, base))["verzoeken"]) == [])


async def test_manager(base: str) -> None:
    print("the house: log in, keep, read, stop after a refusal (bare Home Assistant)")
    from homeassistant.core import HomeAssistant  # noqa: PLC0415

    with tempfile.TemporaryDirectory() as map_:
        hass = HomeAssistant(map_)
        try:
            async with ClientSession(cookie_jar=DummyCookieJar()) as http:
                # a bare HA has no network component for HA's own session: the same session, made here
                JeepManager._nieuwe_cloud = lambda self: cloud.JeepCloud(http, self._cloud_url)
                m = JeepManager(hass, lambda: None, base)
                await m.async_load()
                r = m.report()
                check("not logged in: the public key and nothing else", r["staat"] == "uit" and r["autos"] == [] and len(r["sleutel"]) > 100, str(r)[:80])
                check("a command it does not know is refused", m.refusal("starten", None) is not None and m.refusal("vergrendelen", {}) is not None)
                check("a login without a sealed envelope is refused", m.refusal("inloggen", None) == "no sealed envelope")

                def dicht(**d):
                    return envelop.sluit_envelop(r["sleutel"], {**d, "t": int(time.time() * 1000)}, info=INFO)

                await m._stap("inloggen", dicht(email=jeep_fake.EMAIL, wachtwoord="fout"))
                r2 = m.report()
                opslag = await m._store.async_load() or {}
                check("a wrong password: the sentence, and nothing kept", r2["staat"] == "fout" and "wachtwoord" in r2["fout"] and "wachtwoord" not in opslag and "email" not in opslag, str(r2)[:120])
                ander = envelop.sluit_envelop(r["sleutel"], {"email": jeep_fake.EMAIL, "wachtwoord": jeep_fake.WACHTWOORD, "t": int(time.time() * 1000)})
                await m._stap("inloggen", ander)
                check("an envelope with another label does not open", m.report()["staat"] == "fout")
                await m._stap("inloggen", dicht(email=jeep_fake.EMAIL, wachtwoord=jeep_fake.WACHTWOORD))
                r3 = m.report()
                check("the right one: Verbonden with the car", r3["staat"] == "verbonden" and r3["autos"][0]["accu"] == 72 and r3["account"] == "b***@voorbeeld.nl", str(r3)[:160])
                tekst = json.dumps(r3)
                check("the report holds no password, VIN or plate", jeep_fake.WACHTWOORD not in tekst and jeep_fake.VIN not in tekst and jeep_fake.BIJNAAM not in tekst)
                check("the login stays in this house", (await m._store.async_load())["wachtwoord"] == jeep_fake.WACHTWOORD)

                n = JeepManager(hass, lambda: None, base)
                await n.async_load()
                check("after a restart it is still logged in, with the same key", n.report()["staat"] == "verbonden" and n.report()["sleutel"] == r["sleutel"])
                await zet(http, base, accu=80)
                await n._ronde()
                check("and reads the new state", n.report()["autos"][0]["accu"] == 80, str(n.report())[:120])
                await zet(http, base, stuk=True)
                n._cloud = None
                await n._ronde()
                r4 = n.report()
                check("Jeep's side down: still logged in, the wait grows", r4["staat"] == "verbonden" and r4.get("fout") and n._volgende - time.monotonic() > 500, str(r4)[:120])
                await zet(http, base, stuk=False, wachtwoord="veranderd")
                n._cloud = None
                await n._ronde()
                voor = (await stand(http, base))["pogingen"]
                await n._ronde()
                na = (await stand(http, base))["pogingen"]
                check("a refused login is not tried again and the password is gone", n.report()["staat"] == "opnieuw" and na == voor and "wachtwoord" not in (await n._store.async_load()), str(n.report())[:120])
                await zet(http, base, wachtwoord=jeep_fake.WACHTWOORD)

                await n._stap("inloggen", dicht(email=jeep_fake.EMAIL, wachtwoord=jeep_fake.WACHTWOORD))
                await n._stap("uitloggen", None)
                opslag = await n._store.async_load()
                check("Uitloggen forgets the login and the car", n.report()["staat"] == "uit" and n.report()["autos"] == [] and "email" not in opslag and "wachtwoord" not in opslag)
                check("only logins and reads were sent, all along", alleen_lezen((await stand(http, base))["verzoeken"]) == [])
        finally:
            await hass.async_stop(force=True)


async def main() -> None:
    test_teken()
    test_node_seals()
    test_lees()
    for i, proef in enumerate((test_cloud, test_manager)):
        poort = 5970 + 2 * i + os.getpid() % 2
        proc = await start_fake(poort)
        try:
            await proef(f"http://127.0.0.1:{poort}")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
    print(f"\n{PASS} ok, {FAIL} fail")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    asyncio.run(main())
