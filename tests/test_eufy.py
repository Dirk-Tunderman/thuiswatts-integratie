"""Eufy in our integration, headless (DIR-2207): the envelope, Eufy's crypto, the push parser and the whole route of
the cloud client and push client against a fake Eufy cloud (tests/eufy_fake.py). Run with the HA venv python.

Proves our client speaks the wire format the fake checks (signatures, encrypted bodies, sealed password, MCS frames).
The fake is ours, so this is preparation: a real Eufy login stays open until a real account walks it."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))
sys.path.insert(0, str(ROOT / "tests"))

from aiohttp import ClientSession  # noqa: E402

from thuiswatts.eufy import crypto, envelop, fcm  # noqa: E402
from thuiswatts.eufy.cloud import EufyCloud, EufyFout  # noqa: E402
from thuiswatts.eufy.soort import batterij, soort_van  # noqa: E402

PASS = 0
FAIL = 0
PY = sys.executable


def check(name: str, ok: bool, extra: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  ok  {name}")
    else:
        FAIL += 1
        print(f"FAIL  {name}  {extra}")


def test_envelop() -> None:
    print("envelope (the app seals, the house opens)")
    key = envelop.nieuwe_sleutel()
    pub = envelop.publiek(key)
    check("public key is 97 raw bytes in base64", len(base64.b64decode(pub)) == 97)
    g = envelop.sluit_envelop(pub, {"email": "a@b.nl", "wachtwoord": "x", "land": "NL", "t": int(time.time() * 1000)})
    check("opens", envelop.open_envelop(key, g)["email"] == "a@b.nl")
    oud = envelop.sluit_envelop(pub, {"t": int((time.time() - 16 * 60) * 1000)})
    try:
        envelop.open_envelop(key, oud)
        check("refuses older than 15 minutes", False)
    except envelop.EnvelopFout:
        check("refuses older than 15 minutes", True)
    ander = envelop.nieuwe_sleutel()
    try:
        envelop.open_envelop(ander, g)
        check("another house cannot open it", False)
    except envelop.EnvelopFout:
        check("another house cannot open it", True)
    kapot = dict(g, ct=base64.b64encode(b"\x00" * 40).decode())
    try:
        envelop.open_envelop(key, kapot)
        check("a changed envelope is refused", False)
    except envelop.EnvelopFout:
        check("a changed envelope is refused", True)
    pem = envelop.sleutel_pem(key)
    check("key survives storage", envelop.publiek(envelop.sleutel_uit_pem(pem)) == pub)


def test_node_seals() -> None:
    """The app's own sluit() (app/src/home/eufy.js, WebCrypto in Node) seals; Python opens."""
    print("envelope across languages")
    app = os.environ.get("THUISWATTS_APP")
    if not app:
        print("  --  skipped (set THUISWATTS_APP to the smart-home checkout)")
        return
    key = envelop.nieuwe_sleutel()
    script = (f"import('{app}/app/src/home/eufy.js').then(async m => {{ const e = await m.sluit(process.argv[1], "
              "{email:'w@x.nl', wachtwoord:'Geheim é ü 2207!', land:'NL'}); console.log(JSON.stringify(e)); })")
    out = subprocess.run(["node", "-e", script, envelop.publiek(key)], capture_output=True, text=True, timeout=30, check=False)
    try:
        data = envelop.open_envelop(key, json.loads(out.stdout))
        check("node-sealed login opens in Python", data.get("wachtwoord") == "Geheim é ü 2207!" and data.get("land") == "NL")
    except Exception as err:  # noqa: BLE001
        check("node-sealed login opens in Python", False, f"{type(err).__name__} {out.stderr[-300:]}")


def test_crypto() -> None:
    print("Eufy crypto")
    k = os.urandom(16)
    check("wrap/unwrap", crypto.unwrap(k, crypto.wrap(k, b"hallo")) == b"hallo")
    share = os.urandom(16).hex()
    check("body round-trip", crypto.dec_body(share, crypto.enc_body(share, {"a": 1})) == {"a": 1})
    check("gtoken is md5 hex", len(crypto.gtoken("u")) == 32)
    jpg = b"\xff\xd8\xff\xe0" + os.urandom(600) + b"\xff\xd9"
    check("plain JPEG passes", crypto.picture(jpg, None) == jpg)
    check("not a JPEG is refused", crypto.picture(b"<html>", None) is None)
    check("v2 wrapper around a non-camera JPEG gives no picture", crypto.picture(b"v2_eufysecurity:" + jpg, "X") is None)
    # v1: wrap with our own key derivation (as the fake does) and unwrap
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: PLC0415

    serial, did, code = "T8214P10NEP00002", "EUFYNEP-654321-FGHIJ", "AB12345678"
    key = crypto.image_key(serial, did, code)
    check("v1 key is 16 ASCII hex characters", len(key) == 16 and all(c in b"0123456789ABCDEF" for c in key))
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # noqa: S305 - Eufy's own wrapper
    wrapped = b"eufysecurity:" + serial.encode() + b":" + code.encode() + b":" + e.update(jpg[:256]) + e.finalize() + jpg[256:]
    check("v1 wrapper unwraps to the JPEG", crypto.picture(wrapped, did) == jpg)
    check("v1 with the wrong station gives nothing", crypto.picture(wrapped, "EUFYNEP-999999-ZZZZZ") is None)
    check("id suffix of a non-matching p2p id is 0", crypto._id_suffix("nope") == 0)  # noqa: SLF001


def test_soort() -> None:
    print("device kinds")
    for t, s in ((94, "deurbel"), (5, "deurbel"), (203, "deurbel"), (18, "homebase"), (0, "homebase"), (51, "slot"),
                 (11, "alarm"), (21, "alarm"), (19, "camera"), (30, "camera"), (37, "camera"), (126, "sensor"), (10, "sensor"),
                 (2, "sensor"), (22, "sensor"), (99999, "onbekend"), (None, "onbekend"), ("x", "onbekend")):
        check(f"type {t} is {s}", soort_van(t) == s, soort_van(t))
    check("a robot vacuum on the account", soort_van(0, "T2261") == "stofzuiger")
    check("a light is shown as onbekend", soort_van(None, "T8L00") == "onbekend")
    check("battery from 1101", batterij({"params": [{"param_type": 1101, "param_value": "87"}]}, "deurbel") == 87)
    check("mains camera has no battery", batterij({"device_model": "T8419", "params": [{"param_type": 1101, "param_value": 100}]}, "camera") is None)
    check("homebase has no battery", batterij({"params": [{"param_type": 1101, "param_value": 50}]}, "homebase") is None)


def test_push_parse() -> None:
    print("push messages")
    for v in (0, 1, 127, 128, 300, 2**40):
        check(f"varint {v}", fcm.lees_varint(fcm.varint(v), 0)[0] == v)
    msg = fcm.lees(fcm.veld(1, "a") + fcm.veld(2, 5) + fcm.veld(1, "b"))
    check("protobuf fields", msg[1] == [b"a", b"b"] and msg[2] == [5])
    nu = time.time()
    pl = base64.b64encode(json.dumps({"payload": {"device_sn": "T8214P10NEP00002", "event_type": 3103, "event_time": int(nu),
                                                   "pic_url": "https://security-app-eu.eufylife.com/x.jpg", "unique_id": "u1"}}).encode() + b"\x00").decode()
    g = fcm.gebeurtenis({"payload": pl, "type": "3"}, nu)
    check("a ring is aanbellen", g and g["soort"] == "aanbellen" and g["serial"] == "T8214P10NEP00002" and g["uid"] == "u1", str(g))
    check("its picture url", g and g["foto"].endswith("/x.jpg"))
    nested = json.dumps({"a": 3101, "s": "T8160P11NEP00003", "event_time": int(nu * 1000)})
    g2 = fcm.gebeurtenis({"payload": base64.b64encode(json.dumps({"payload": nested}).encode()).decode()}, nu)
    check("motion with short keys, ms time", g2 and g2["soort"] == "beweging" and g2["serial"] == "T8160P11NEP00003" and abs(g2["t"] - nu) < 2, str(g2))
    check("a battery message is no event", fcm.gebeurtenis({"payload": base64.b64encode(b'{"event_type":6,"device_sn":"X1"}').decode()}) is None)
    check("garbage is no event", fcm.gebeurtenis({"payload": "!!!"}) is None)
    check("an odd serial is refused", fcm.gebeurtenis({"payload": base64.b64encode(b'{"event_type":3103,"device_sn":"../x y"}').decode()}) is None)
    login = fcm.lees(fcm.login_verzoek("4242424242", "987654321", ["p1"]))
    check("MCS login carries the token and seen ids", login[5] == [b"987654321"] and login[10] == [b"p1"] and login[16] == [2])
    ck = fcm.lees(fcm.checkin_verzoek())
    check("checkin has fragment 0 and version 3", ck.get(20) == [0] and ck.get(14) == [3])


async def start_fake(*args: str, poort: int) -> subprocess.Popen:
    proc = subprocess.Popen([PY, str(ROOT / "tests" / "eufy_fake.py"), "--poort", str(poort), *args], stdout=subprocess.PIPE, text=True)
    regel = await asyncio.get_running_loop().run_in_executor(None, proc.stdout.readline)
    if "eufy-nep" not in regel:
        raise RuntimeError("fake did not start")
    return proc


async def stand(http: ClientSession, base: str) -> dict:
    async with http.get(f"{base}/_fake/stand") as r:
        return await r.json()


def nieuw(http: ClientSession, base: str) -> EufyCloud:
    return EufyCloud(None, EufyCloud.nieuw_toestel(), base, http=http)


async def test_route() -> None:
    print("the route against the fake Eufy cloud")
    import eufy_fake  # noqa: PLC0415

    poort = 5990 + os.getpid() % 7
    base = f"http://127.0.0.1:{poort}"
    proc = await start_fake("--captcha", "--code", "--v1", poort=poort)
    try:
        async with ClientSession() as http:
            c = nieuw(http, base)
            stap = await c.login(eufy_fake.EMAIL, "fout-wachtwoord", "NL")
            check("wrong password is a fout with a Dutch sentence", stap.soort == "fout" and "wachtwoord" in (stap.fout or ""), str(stap))
            stap = await c.login(eufy_fake.EMAIL, eufy_fake.WACHTWOORD, "NL")
            check("then Eufy asks a captcha (image)", stap.soort == "captcha" and (stap.captcha or "").startswith("data:image/"), str(stap)[:80])
            stap = await c.login(eufy_fake.EMAIL, eufy_fake.WACHTWOORD, "NL", captcha="ZZZZ")
            check("a wrong captcha asks again", stap.soort == "captcha" and stap.fout, str(stap)[:80])
            stap = await c.login(eufy_fake.EMAIL, eufy_fake.WACHTWOORD, "NL", captcha=eufy_fake.CAPTCHA_ANTWOORD)
            check("then the e-mailed code", stap.soort == "code", str(stap)[:80])
            try:
                await c.apparaten()
                check("a limited token cannot list devices", False)
            except EufyFout as err:
                check("a limited token cannot list devices", err.opnieuw)
            stap = await c.verifieer(eufy_fake.EMAIL, eufy_fake.WACHTWOORD, "NL", "000000")
            check("a wrong code asks again", stap.soort == "code" and stap.fout, str(stap))
            stap = await c.verifieer(eufy_fake.EMAIL, eufy_fake.WACHTWOORD, "NL", eufy_fake.CODE)
            check("the right code logs in", stap.soort == "ok", str(stap))
            sessie = c.sessie()
            check("the session holds no password", eufy_fake.WACHTWOORD not in json.dumps(sessie))
            s = await stand(http, base)
            check("Eufy received the real password (decrypted at the fake)", s["wachtwoorden"][-1] == __import__("hashlib").sha256(eufy_fake.WACHTWOORD.encode()).hexdigest()[:12])

            # a restart: a new client from the stored session lists the devices
            c2 = nieuw(http, base)
            c2.herstel(sessie)
            lijst = await c2.apparaten()
            soorten = {a["serial"]: a["soort"] for a in lijst}
            check("all eleven devices on the account", len(lijst) == 11, str(soorten))
            per = {}
            for a in lijst:
                per.setdefault(a["soort"], []).append(a["serial"][:5])
            print("      per soort:", json.dumps(per, sort_keys=True))
            check("every kind", set(per) == {"homebase", "deurbel", "camera", "slot", "sensor", "alarm", "stofzuiger", "onbekend"}, str(per))
            onb = next(a for a in lijst if a["soort"] == "onbekend")
            check("the unknown one keeps its name, model and type", onb["naam"] == "Nieuw ding" and onb["model"] == "T9999" and onb["type"] == 99999, str(onb))
            check("a sensor has no battery percentage (1101 is none there)", all(a["batterij"] is None for a in lijst if a["soort"] == "sensor"))
            check("the vacuum's alias name", any(a["naam"] == "Robot" for a in lijst))
            check("doorbell, homebase, camera, lock", soorten.get("T8214P10NEP00002") == "deurbel" and soorten.get("T8030P23NEP00001") == "homebase"
                  and soorten.get("T8160P11NEP00003") == "camera" and soorten.get("T8520P00NEP00004") == "slot", str(soorten))
            deur = next(a for a in lijst if a["serial"] == "T8214P10NEP00002")
            check("doorbell battery and name", deur["batterij"] == 87 and deur["naam"] == "Voordeur", str(deur))
            cam = next(a for a in lijst if a["serial"] == "T8160P11NEP00003")
            check("camera under its HomeBase", cam["station"] == "T8030P23NEP00001")

            # push: register, tell Eufy, connect, ring
            ontvangen: list[dict] = []

            async def bericht(app_data: dict) -> None:
                ontvangen.append(app_data)

            push = fcm.FcmPush(http, None, bericht, base)
            creds = await push.registreer()
            check("push registered", creds["token"] == "nep-fcm-token-2207" and creds["android_id"] == "4242424242", str(creds))
            await c2.meld_push(creds["token"])
            s = await stand(http, base)
            check("Eufy knows our push token, both hosts", s["push_token"] == "nep-fcm-token-2207" and s["eufylife"] == 2, str(s))
            taak = asyncio.ensure_future(push.run())
            for _ in range(50):
                if push.verbonden:
                    break
                await asyncio.sleep(0.1)
            check("MCS connected", push.verbonden)
            t0 = time.monotonic()
            async with http.post(f"{base}/_fake/bel", json={}) as r:
                bel = await r.json()
            for _ in range(50):
                if len(ontvangen) >= 2:
                    break
                await asyncio.sleep(0.05)
            check("the ring arrives within a second", len(ontvangen) >= 1 and time.monotonic() - t0 < 1, f"{len(ontvangen)}")
            g = fcm.gebeurtenis(ontvangen[0]) if ontvangen else None
            check("as aanbellen at the Voordeur", g and g["soort"] == "aanbellen" and g["serial"] == "T8214P10NEP00002", str(g))
            foto = await c2.foto(g["foto"], g["serial"], g["station"]) if g else None
            check("its v1 picture is a JPEG", bool(foto) and foto[:3] == b"\xff\xd8\xff" and foto[-2:] == b"\xff\xd9", str(len(foto or b"")))
            check("the ring came twice (as Eufy sends it)", len(ontvangen) == 2)
            check("a picture from another host is not fetched", await c2.foto("https://evil.example/x.jpg", "T8214P10NEP00002", None) is None)
            del bel
            # a kicked session (Dirk's phone logged in with the same account)
            async with http.post(f"{base}/_fake/schop") as r:
                await r.read()
            try:
                await c2.apparaten()
                check("a kicked session asks to log in again", False)
            except EufyFout as err:
                check("a kicked session asks to log in again", err.opnieuw)
            taak.cancel()
    finally:
        proc.terminate()
        proc.wait(timeout=5)


async def main() -> None:
    test_envelop()
    test_node_seals()
    test_crypto()
    test_soort()
    test_push_parse()
    await test_route()
    print(f"\n{PASS} ok, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    asyncio.run(main())
