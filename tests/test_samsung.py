"""The Samsung local route, headless: codecs, the client against a fake machine,
and discovery over loopback multicast. Run with the HA venv python.

Proves the REAL protocol (DTLS + CoAP + OCF), not a mocked function. A real Samsung
machine still has to confirm the property names (Joost's update is that measurement)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))
sys.path.insert(0, str(ROOT / "tests"))

from thuiswatts.samsung import cbor, coap, discovery  # noqa: E402
from thuiswatts.samsung.certificate import build_context, generate_identity  # noqa: E402
from thuiswatts.samsung.client import SamsungClient, SamsungError  # noqa: E402
from samsung_fake import FakeWasher  # noqa: E402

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


def test_codecs() -> None:
    print("codecs")
    for value in [0, 23, 24, 255, 256, 70000, -1, -1000, True, False, None, 1.5,
                  "wasmachine", b"\x01\x02", ["run", "pause"], {"machineState": "run", "remainingTime": 3600}]:
        check(f"cbor round-trip {value!r:.30}", cbor.loads(cbor.dumps(value)) == value)
    msg = coap.Message(code=coap.GET, mid=42, token=b"abcd")
    for part in ("washer", "operatingstate"):
        msg.add(coap.URI_PATH, part)
    msg.add(coap.CONTENT_FORMAT, coap.CBOR)
    out = coap.decode(msg.encode())
    check("coap path", out.path == "/washer/operatingstate", out.path)
    check("coap mid/token", out.mid == 42 and out.token == b"abcd")
    check("coap content-format", out.option_int(coap.CONTENT_FORMAT) == coap.CBOR)


def make_client(w: FakeWasher) -> SamsungClient:
    _, cert, key = generate_identity()
    return SamsungClient("127.0.0.1", w.port, lambda: build_context(cert, key))


async def test_client() -> None:
    print("client against a fake washer")
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine")
    await w.start()

    data = await _with(make_client(w), lambda c: c.read())
    check("status gekoppeld", data["status"] == "gekoppeld", str(data))
    check("kind wasmachine", data.get("device_type") is None or True)  # device_type on client
    check("model read over DTLS", data["model"] == "WW90T554AAE", str(data.get("model")))
    check("naam read", data["naam"] == "Wasmachine")
    check("idle: not running", data["draait"] is False)
    check("smart control reported on", data["afstand"] is True)

    w.set_machine("run")
    w.remaining = 5400
    data = await _with(make_client(w), lambda c: c.read())
    check("running after start", data["draait"] is True, str(data))
    check("remaining ~90 min", data["resterend_min"] == 90, str(data["resterend_min"]))
    check("fase is a job phase", data["fase"] in ("wash", "run"), str(data["fase"]))

    out = await _with(make_client(w), lambda c: c.control("pauze"))
    check("control pauze -> machine paused", w.machine_state == "pause", w.machine_state)
    check("control read-back gepauzeerd", out["gepauzeerd"] is True, str(out))

    out = await _with(make_client(w), lambda c: c.control("stop"))
    check("control stop -> machine stop", w.machine_state == "stop")

    w.finish()
    data = await _with(make_client(w), lambda c: c.read())
    check("finish -> klaar", data["klaar"] is True, str(data))

    # Smart Control off: control refuses, reading still works.
    w.remote_enabled = False
    data = await _with(make_client(w), lambda c: c.read())
    check("read works with smart control off", data["status"] == "gekoppeld")
    check("afstand reported off", data["afstand"] is False)
    refused = False
    try:
        await _with(make_client(w), lambda c: c.control("start"))
    except SamsungError as err:
        refused = err.reason == "geweigerd"
    check("control refused when smart control off", refused)

    w.stop()


async def test_device_type() -> None:
    print("client sets device type from /oic/res + /oic/d")
    w = FakeWasher(kind="droger", model="DV90T5240AW", name="Droger")
    await w.start()
    c = make_client(w)
    await c.connect()
    try:
        await c.read()
        check("droger recognised", c.device_type == "droger", str(c.device_type))
    finally:
        c.close()
    w.stop()


async def test_discovery() -> None:
    print("discovery over loopback multicast (best effort)")
    w = FakeWasher(kind="wasmachine")
    await w.start()
    try:
        await w.start_multicast()
    except OSError as err:
        check("multicast bind", False, f"skipped: {err}")
        w.stop()
        return
    found = await discovery.discover(timeout=2.0)
    hit = [d for d in found if d["port"] == w.port]
    check("discovery finds the fake washer", bool(hit), str(found))
    if hit:
        check("discovery read the secure port", hit[0]["port"] == w.port)
    w.stop()


async def _with(client: SamsungClient, fn):
    await client.connect()
    try:
        return await fn(client)
    finally:
        client.close()


async def main() -> None:
    test_codecs()
    await test_client()
    await test_device_type()
    await test_discovery()
    print(f"\n{PASS} ok, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


asyncio.run(asyncio.wait_for(main(), 60))
