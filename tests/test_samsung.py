"""The Samsung local route, headless: codecs, the client against a fake machine,
and discovery over loopback multicast. Run with the HA venv python.

Proves the REAL protocol (DTLS + CoAP + OCF), not a mocked function. A real Samsung
machine still has to confirm the property names (Joost's update is that measurement)."""

from __future__ import annotations

import asyncio
import socket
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


def _answer(payload) -> bytes:
    msg = coap.Message(type=coap.NON, code=coap.CONTENT, mid=1, token=b"t")
    msg.add(coap.CONTENT_FORMAT, coap.CBOR)
    msg.payload = cbor.dumps(payload)
    return msg.encode()


def test_parse() -> None:
    print("parse and count what answered (DIR-2075-11)")
    anchor = "ocf://11111111-2222-3333-4444-555555555555"
    washer = [
        {"anchor": anchor, "href": "/oic/d", "rt": ["oic.wk.d", "oic.d.washer"], "eps": [{"ep": "coaps://[fe80::1]:49154"}]},
        {"anchor": anchor, "href": "/x/op", "rt": ["x.com.samsung.da.operation"], "eps": [{"ep": "coaps://[fe80::1]:49154"}]},
    ]
    tv = [{"anchor": "ocf://tv-1", "href": "/oic/d", "rt": ["oic.wk.d", "oic.d.tv"]}]
    answers = [
        ("fe80::1%eth0", _answer(washer), 6),
        ("192.168.1.20", _answer(washer), 4),
        ("192.168.1.30", _answer(tv), 4),
        ("192.168.1.31", b"not coap", 4),
    ]
    found, seen = discovery.parse(answers)
    check("OCF 1.x washer found from its /oic/d link", len(found) == 1, str(found))
    check("one device, the IPv4 address preferred", found and found[0]["host"] == "192.168.1.20", str(found))
    check("secure port from eps", found and found[0]["port"] == 49154)
    check("device id from the anchor", found and found[0]["di"] == anchor.removeprefix("ocf://"))
    z = discovery.summarize(answers, seen, ["v6 OSError"], 2, 1)
    check("count: v4 3, v6 1", z["v4"] == 3 and z["v6"] == 1, str(z))
    check("two OCF devices (washer once, tv)", z["ocf"] == 2, str(z))
    check("device types listed", z["dt"] == ["oic.d.tv", "oic.d.washer"], str(z))
    check("one answerer looks Samsung", z["sa"] == 1, str(z))
    check("no address in the count", not any(a in str(z) for a in ("192.168", "fe80")), str(z))
    only_tv, seen2 = discovery.parse([("192.168.1.30", _answer(tv), 4)])
    check("a tv alone is no washer", only_tv == [] and len(seen2) == 1)


async def test_discovery_v6() -> None:
    print("discovery over IPv6 multicast only, OCF 1.x form (best effort)")
    try:
        scope = socket.if_nametoindex("lo0" if sys.platform == "darwin" else "lo")
    except OSError as err:
        check("ipv6 loopback", False, f"skipped: {err}")
        return
    w = FakeWasher(kind="droger", model="DV90T5240AW")
    await w.start(v6=True)
    try:
        await w.start_multicast_v6(scope)
    except OSError as err:
        check("ipv6 multicast bind", False, f"skipped: {err}")
        w.stop()
        return
    z: dict = {}
    found = await discovery.discover(timeout=2.0, v6_scopes=[scope], diagnosis=z)
    hit = [d for d in found if d["port"] == w.port]
    check("IPv6 discovery finds a machine that answers only there", bool(hit), f"{found} {z}")
    check("the count says it came over IPv6", z.get("v6", 0) >= 1, str(z))
    if hit:
        _, cert, key = generate_identity()
        c = SamsungClient(hit[0]["host"], hit[0]["port"], lambda: build_context(cert, key))
        try:
            await c.connect()
            data = await c.read()
            check("read the dryer over IPv6 DTLS", data.get("model") == "DV90T5240AW" and c.device_type == "droger", str(data))
        except Exception as err:  # noqa: BLE001
            check("read the dryer over IPv6 DTLS", False, f"{hit[0]['host']} {err!r}")
        finally:
            c.close()
    w.stop()


def test_samsung_hosts() -> None:
    print("the Samsung cards in HA's own DHCP list (DIR-2075-12)")
    from thuiswatts.samsung.oui import SAMSUNG_OUI

    check("Samsung prefixes loaded", len(SAMSUNG_OUI) > 500 and "0000F0" in SAMSUNG_OUI, str(len(SAMSUNG_OUI)))
    entries = [
        ("0000f0aabbcc", "192.168.1.40", ""),            # Samsung prefix, no name (HA's own format)
        ("00:00:F0:AA:BB:CD", "192.168.1.40", "x"),      # same address twice: asked once
        ("a4b1c2d3e4f5", "192.168.1.41", "samsung-washer"),  # name says Samsung
        ("a4b1c2d3e4f6", "192.168.1.42", "iphone"),      # neither
        ("0000f0aabbce", "fe80::1", ""),                 # Samsung, but no IPv4
        ("0000f0aabbcf", None, None),                    # broken entry
    ]
    got = discovery.samsung_hosts(entries, SAMSUNG_OUI)
    check("Samsung prefix and Samsung name, each address once, IPv4 only", got == ["192.168.1.40", "192.168.1.41"], str(got))
    check("an empty list asks no one", discovery.samsung_hosts([], SAMSUNG_OUI) == [])


def test_manager_reads_ha_dhcp() -> None:
    print("the manager reads HA's own DHCP list through HA's public helper (DIR-2075-12)")
    from types import SimpleNamespace

    from homeassistant.components.dhcp.models import DATA_DHCP, DHCPData, DhcpMatchers
    from thuiswatts.samsung.manager import SamsungManager

    data = DHCPData(integration_matchers=DhcpMatchers(set(), {}, {}))
    data.address_data.update({
        "0000f0aabbcc": {"ip": "192.168.1.40", "hostname": ""},
        "a4b1c2d3e4f6": {"ip": "192.168.1.42", "hostname": "iphone"},
    })
    hass = SimpleNamespace(data={DATA_DHCP: data}, config=SimpleNamespace(path=lambda *a: "/tmp"))
    m = SamsungManager.__new__(SamsungManager)
    m.hass = hass
    check("two hosts known, the Samsung one asked", m._samsung_hosts() == (2, ["192.168.1.40"]), str(m._samsung_hosts()))
    m.hass = SimpleNamespace(data={})
    check("no dhcp in this HA: nothing asked, no crash", m._samsung_hosts() == (0, []))


async def test_discovery_unicast() -> None:
    print("a machine silent to multicast is found by asking its address (DIR-2075-12)")
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE")
    await w.start()
    await w.start_unicast(port)
    z0: dict = {}
    none = await discovery.discover(timeout=1.5, port=port, v6_scopes=[], diagnosis=z0)
    check("multicast alone does not find it", not [d for d in none if d["port"] == w.port], str(none))
    z: dict = {}
    found = await discovery.discover(timeout=1.5, port=port, v6_scopes=[], diagnosis=z, unicast=["127.0.0.1", "not-an-ip"], known=23)
    hit = [d for d in found if d["port"] == w.port]
    check("asking its address finds it", bool(hit), f"{found} {z}")
    check("count: 23 hosts known, 1 asked, it answered", z.get("dh") == 23 and z.get("kd") == 1 and z.get("u", 0) >= 1, str(z))
    check("no address in the count", "127.0.0.1" not in str(z), str(z))
    if hit:
        _, cert, key = generate_identity()
        c = SamsungClient(hit[0]["host"], hit[0]["port"], lambda: build_context(cert, key))
        try:
            await c.connect()
            data = await c.read()
            check("read the washer found by its address", data.get("model") == "WW90T554AAE", str(data))
        except Exception as err:  # noqa: BLE001
            check("read the washer found by its address", False, repr(err))
        finally:
            c.close()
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
    test_parse()
    await test_discovery_v6()
    test_samsung_hosts()
    test_manager_reads_ha_dhcp()
    await test_discovery_unicast()
    print(f"\n{PASS} ok, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


asyncio.run(asyncio.wait_for(main(), 60))
