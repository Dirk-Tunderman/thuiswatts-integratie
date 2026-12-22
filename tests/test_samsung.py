"""The Samsung local route, headless: codecs, the certificate identity, the client against a
fake appliance of every kind, the per-IP route (localthings' way), and multicast discovery.
Run with the HA venv python. With names it runs only those tests (test_samsung.py test_blocks
test_separate), so the slow ones can run next to each other; --list prints the names.

Proves the REAL protocol (DTLS + CoAP + OCF) and the REAL resource names, not a mock. A real
Samsung machine still has to confirm the units accept our certificate (Joost's install)."""

from __future__ import annotations

import asyncio
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))
sys.path.insert(0, str(ROOT / "tests"))

from thuiswatts.samsung import cbor, coap, discovery  # noqa: E402
from thuiswatts.samsung.certificate import (  # noqa: E402
    SAMSUNG_CLIENT_UUID,
    build_context,
    generate_identity,
    has_acl_uuid,
)
from thuiswatts.samsung.client import SamsungClient, SamsungError, kind_from_types  # noqa: E402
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
                  "wasmachine", b"\x01\x02", ["Run", "Pause"],
                  {"x.com.samsung.da.state": "Run", "x.com.samsung.da.remainingTime": "01:30:00"}]:
        check(f"cbor round-trip {value!r:.30}", cbor.loads(cbor.dumps(value)) == value)
    msg = coap.Message(code=coap.GET, mid=42, token=b"abcd")
    for part in ("operational", "state", "vs", "0"):
        msg.add(coap.URI_PATH, part)
    msg.add(coap.CONTENT_FORMAT, coap.CBOR)
    out = coap.decode(msg.encode())
    check("coap path", out.path == "/operational/state/vs/0", out.path)
    check("coap mid/token", out.mid == 42 and out.token == b"abcd")


def test_certificate() -> None:
    print("certificate identity keyed to the Samsung cloud UUID (DIR-2206)")
    uuid, cert_pem, key_pem = generate_identity()
    text = cert_pem.decode()
    check("uses the pinned ACL UUID by default", uuid == SAMSUNG_CLIENT_UUID, uuid)
    # The uuid: token must be in the subject (TizenRT finds it with memmem).
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(cert_pem)
    subject = cert.subject.rfc4514_string()
    check("uuid: token in the subject", f"uuid:{SAMSUNG_CLIENT_UUID}" in subject, subject)
    check("urn:uuid in the CN", f"urn:uuid:{SAMSUNG_CLIENT_UUID}" in subject, subject)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    check("urn:uuid in a SAN", f"urn:uuid:{SAMSUNG_CLIENT_UUID}" in uris, str(uris))
    ctx = build_context(cert_pem, key_pem)
    check("context builds with our cipher", ctx is not None)


def test_kind_map() -> None:
    print("device kind from OCF types")
    cases = {
        "oic.d.washer": "wasmachine", "oic.d.dryer": "droger", "oic.d.airconditioner": "airco",
        "oic.d.refrigerator": "koelkast", "oic.d.oven": "oven", "oic.d.dishwasher": "vaatwasser",
    }
    for rt, kind in cases.items():
        check(f"{rt} -> {kind}", kind_from_types(["oic.wk.d", rt]) == kind, kind_from_types([rt]))
    check("washeroperatingstate is not a washer device", kind_from_types(["x.com.st.washeroperatingstate"]) is None)
    check("a bare bridge is no appliance", kind_from_types(["oic.wk.d", "oic.d.bridge"]) is None)


def make_client(w: FakeWasher, host: str = "127.0.0.1") -> SamsungClient:
    _, cert, key = generate_identity()
    return SamsungClient(host, w.port, lambda: build_context(cert, key))


async def _with(client: SamsungClient, fn):
    await client.connect()
    try:
        return await fn(client)
    finally:
        client.close()


async def test_laundry() -> None:
    print("client against a fake washer, real resource names")
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine")
    await w.start()

    data = await _with(make_client(w), lambda c: c.read())
    check("status gekoppeld", data.get("status") == "gekoppeld", str(data))
    check("kind wasmachine", data.get("kind") == "wasmachine", str(data.get("kind")))
    check("model over DTLS", data.get("model") == "WW90T554AAE", str(data.get("model")))
    check("board family (mn) like HA's SmartThings model", data.get("mn") == "DA_WM_TP2_20_COMMON", str(data.get("mn")))
    check("naam read", data.get("naam") == "Wasmachine")
    check("power on", data.get("aan") is True, str(data.get("aan")))
    check("idle: not running", data.get("draait") is False, str(data))
    check("remaining 0 when idle", data.get("resterend_min") == 0, str(data.get("resterend_min")))
    check("smart control on", data.get("afstand") is True)

    w.set_running("01:30:00")
    data = await _with(make_client(w), lambda c: c.read())
    check("running after start", data.get("draait") is True, str(data))
    check("remaining ~90 min", data.get("resterend_min") == 90, str(data.get("resterend_min")))
    check("fase is a job phase", data.get("fase") == "Wash", str(data.get("fase")))

    w.finish()
    data = await _with(make_client(w), lambda c: c.read())
    check("finish -> klaar", data.get("klaar") is True, str(data))

    # control (DIR-2075, not DIR-2206 scope) still works against the fake.
    out = await _with(make_client(w), lambda c: c.control("pauze"))
    check("control pauze -> machine paused", w.state == "Pause", w.state)
    check("control read-back gepauzeerd", out.get("gepauzeerd") is True, str(out))

    # Smart Control off: control refuses, reading still works.
    w.set_state("Ready")
    w.remote_enabled = False
    data = await _with(make_client(w), lambda c: c.read())
    check("read works with smart control off", data.get("status") == "gekoppeld")
    check("afstand reported off", data.get("afstand") is False)
    refused = False
    try:
        await _with(make_client(w), lambda c: c.control("start"))
    except SamsungError as err:
        refused = err.reason == "smart_control_uit"
    check("control refused when smart control off", refused)
    w.stop()


async def _reason(w: FakeWasher, action: str) -> str | None:
    try:
        await _with(make_client(w), lambda c: c.control(action))
    except SamsungError as err:
        return err.reason
    return None


async def test_state_only_in_device0() -> None:
    """DIR-2274: /oic/res lists nothing with state (the real shape); it is read from /device/0."""
    print("state lives in /device/0, not in /oic/res")
    w = FakeWasher(kind="droger", model="DV90T5240", name="Droger")
    await w.start()
    check("fake advertises no state resource", not any("operational" in l["href"] for l in w._res_links()))
    data = await _with(make_client(w), lambda c: c.read())
    check("state read: aan, afstand, fase", data.get("aan") is True and data.get("afstand") is True and data.get("fase") == "None", str(data))
    check("the report says how it read", str(data.get("bron", "")).startswith("d0 5 res "), str(data.get("bron")))
    out = await _with(make_client(w), lambda c: c.control("start"))
    check("start reaches the machine", w.state == "Run" and out["draait"] is True, f"{w.state} {out}")
    w.stop()


async def test_without_device0() -> None:
    """A model without the collection: each resource is asked on its own path."""
    print("no /device/0: the single resources")
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine", d0=False)
    await w.start()
    data = await _with(make_client(w), lambda c: c.read())
    check("read without /device/0", data.get("aan") is True and data.get("afstand") is True and data.get("model") == "WW90T554AAE", str(data))
    check("the report says /device/0 is missing", str(data.get("bron", "")).startswith("d0 4.04"), str(data.get("bron")))
    check("start works without /device/0", await _reason(w, "start") is None and w.state == "Run", w.state)
    w.stop()


async def test_refusal_reasons() -> None:
    """DIR-2274: a refusal says why, in a word the server turns into a sentence."""
    print("refusal reasons")
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine", refuse=True)
    await w.start()
    check("the appliance says no", await _reason(w, "start") == "machine_weigert")
    w.stop()
    w = FakeWasher(kind="koelkast", model="RF", name="Koelkast")
    await w.start()
    check("no operating state at all", await _reason(w, "start") == "geen_stand")
    w.stop()


async def test_all_kinds() -> None:
    print("every appliance kind is found and read, read-only (DIR-2206)")
    kinds = [
        ("droger", "DV90T5240AW", False),
        ("airco", "AR09TXFYAWKN", False),
        ("koelkast", "RB38T", True),
        ("oven", "NV7B41", False),
        ("vaatwasser", "DW60M", False),
    ]
    for kind, model, power in kinds:
        w = FakeWasher(kind=kind, model=model, name=kind.title(), power=power)
        await w.start()
        c = make_client(w)
        try:
            await c.connect()
            data = await c.read()
            check(f"{kind}: recognised", c.device_type == kind, str(c.device_type))
            check(f"{kind}: status gekoppeld", data["status"] == "gekoppeld", str(data))
            check(f"{kind}: power reported", data["aan"] is power, str(data.get("aan")))
            check(f"{kind}: model read", data.get("model") == model, str(data.get("model")))
        except Exception as err:  # noqa: BLE001
            check(f"{kind}: read", False, repr(err))
        finally:
            c.close()
        w.stop()


async def test_per_ip() -> None:
    print("per-IP route: sweep a known IP's localthings ports, then read over DTLS (DIR-2206)")
    w = FakeWasher(kind="airco", model="AR09", name="Airco", power=True)
    port = await w.start()  # ephemeral loopback port; we point the sweep at it
    try:
        live = await discovery.sweep(["127.0.0.1"], ports=(port,), timeout=0.6)
        check("sweep finds the live port", (("127.0.0.1", port) in live), str(live))
        # a closed port is not reported
        closed = await discovery.sweep(["127.0.0.1"], ports=(port + 1 if port < 65000 else port - 1,), timeout=0.6)
        check("sweep skips a closed port", closed == [], str(closed))
        if live:
            c = make_client(w)
            try:
                await c.connect()
                data = await c.read()
                check("read the appliance found per IP", data["status"] == "gekoppeld" and c.device_type == "airco", str(data))
            finally:
                c.close()
    finally:
        w.stop()


async def test_manager_per_ip() -> None:
    print("manager runs the per-IP route end to end with a stubbed identity")
    from thuiswatts.samsung.manager import SamsungManager

    w = FakeWasher(kind="vaatwasser", model="DW60", name="Vaatwasser", power=True)
    port = await w.start()
    _, cert, key = generate_identity()

    mgr = SamsungManager.__new__(SamsungManager)  # bypass HA in __init__
    mgr._per_addr = {}
    mgr.hass = None
    mgr._loaded = True
    mgr._snapshot = {"gezocht": None, "machines": []}
    mgr._addr = {}
    mgr._lock = asyncio.Lock()
    mgr._enabled = True
    mgr._vendor = None
    mgr.extra_ips = ["127.0.0.1"]
    mgr.probe_ports = (port,)

    class _Id:
        def context(self, pin_cipher=True):
            return build_context(cert, key, pin_cipher=pin_cipher)

    mgr._identity = _Id()

    async def _no_adapters():
        return None

    mgr._adapters = _no_adapters  # type: ignore[assignment]
    try:
        await mgr.async_refresh()
    except Exception as err:  # noqa: BLE001
        check("manager refresh ran", False, repr(err))
        w.stop()
        return
    snap = mgr.report()
    check("snapshot has a machine", bool(snap and snap["machines"]), str(snap))
    m = (snap["machines"] or [{}])[0]
    check("manager read the dishwasher per IP", m.get("s") == "gekoppeld" and m.get("k") == "vaatwasser", str(m))
    check("wire carries the board family (mn)", m.get("mn") == "DA_WM_TP2_20_COMMON", str(m.get("mn")))
    check("zoek counts the per-IP route", snap["zoek"].get("ip", {}).get("ig", 0) >= 1, str(snap["zoek"]))
    check("no address in the count", not any(a in str(snap["zoek"]) for a in ("127.0.0", str(port))), str(snap["zoek"]))
    w.stop()


class _Silent(asyncio.DatagramProtocol):
    """A UDP port that takes every datagram and never answers: what a firewalled phone or an
    address nobody uses looks like to a UDP probe (no reply, and no ICMP refusal)."""


async def _silent_port() -> tuple[asyncio.DatagramTransport, int]:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(_Silent, local_addr=("127.0.0.1", 0))
    return transport, transport.get_extra_info("sockname")[1]


async def test_sweep_silent() -> None:
    print("DIR-2207 (Joost 21-12: 239 of 253 addresses 'live'): only a port that answers is live")
    transport, port = await _silent_port()
    try:
        live = await discovery.sweep(["127.0.0.1"], ports=(port,), timeout=0.6)
        check("a silent address is not live", live == [], str(live))
    finally:
        transport.close()


def _manager(cert: bytes, key: bytes, candidates: list[tuple[str, int]]):
    """A SamsungManager without HA whose per-IP route returns exactly these candidates."""
    from thuiswatts.samsung.manager import SamsungManager

    mgr = SamsungManager.__new__(SamsungManager)  # bypass HA in __init__
    mgr._per_addr = {}
    mgr.hass = None
    mgr._loaded = True
    mgr._snapshot = {"gezocht": None, "machines": []}
    mgr._addr = {}
    mgr._lock = asyncio.Lock()
    mgr._enabled = True
    mgr._vendor = None
    mgr.extra_ips = []
    mgr._last_host_count = len(candidates)

    class _Id:
        def context(self, pin_cipher=True):
            return build_context(cert, key, pin_cipher=pin_cipher)

    async def _no_adapters():
        return None

    async def _candidates():
        return list(candidates)

    mgr._identity = _Id()
    mgr._adapters = _no_adapters  # type: ignore[assignment]
    mgr._per_ip_candidates = _candidates  # type: ignore[assignment]
    return mgr


async def test_manager_reads_every_candidate() -> None:
    print("DIR-2207: a machine behind 20 silent addresses is still read (no fixed first 16)")
    from thuiswatts.samsung import manager as manager_mod

    silent = [await _silent_port() for _ in range(20)]
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine", power=True)
    port = await w.start()
    _, cert, key = generate_identity()
    old_timeout = manager_mod.CONNECT_TIMEOUT
    manager_mod.CONNECT_TIMEOUT = 1.5  # a silent candidate costs this; keeps the test short
    try:
        mgr = _manager(cert, key, [("127.0.0.1", p) for _, p in silent] + [("127.0.0.1", port)])
        await mgr.async_refresh()
        snap = mgr.report() or {}
        found = [m for m in snap.get("machines", []) if m.get("s") == "gekoppeld"]
        check("the washer at place 21 is read", any(m.get("k") == "wasmachine" for m in found), str(snap.get("machines", [])[-2:]))
    finally:
        manager_mod.CONNECT_TIMEOUT = old_timeout
        w.stop()
        for t, _ in silent:
            t.close()


async def test_manager_many_machines() -> None:
    print("DIR-2207: every live appliance is read, also more than 16")
    fakes = [FakeWasher(kind="koelkast", model=f"RF{i:02d}", name=f"Koelkast {i}", power=True) for i in range(20)]
    for i, f in enumerate(fakes):
        f.uuid = f"11111111-2222-3333-4444-{i:012d}"  # 20 different appliances, not one found 20 times
    ports = [await f.start() for f in fakes]
    _, cert, key = generate_identity()
    try:
        mgr = _manager(cert, key, [("127.0.0.1", p) for p in ports])
        await mgr.async_refresh()
        snap = mgr.report() or {}
        read = [m for m in snap.get("machines", []) if m.get("s") == "gekoppeld"]
        check("all 20 appliances read", len(read) == 20, f"{len(read)} gelezen")
    finally:
        for f in fakes:
            f.stop()


async def test_discovery() -> None:
    print("multicast discovery over loopback (best effort), now any appliance")
    w = FakeWasher(kind="airco", model="AR09")
    await w.start()
    try:
        await w.start_multicast()
    except OSError as err:
        check("multicast bind", False, f"skipped: {err}")
        w.stop()
        return
    found = await discovery.discover(timeout=2.0)
    hit = [d for d in found if d["port"] == w.port]
    check("multicast finds the fake airco", bool(hit), str(found))
    if hit:
        check("kind from the res answer", hit[0]["kind"] == "airco", str(hit[0]))
    w.stop()


def _answer(payload) -> bytes:
    msg = coap.Message(type=coap.NON, code=coap.CONTENT, mid=1, token=b"t")
    msg.add(coap.CONTENT_FORMAT, coap.CBOR)
    msg.payload = cbor.dumps(payload)
    return msg.encode()


def test_parse() -> None:
    print("parse and count what answered (DIR-2075-11, generalised)")
    anchor = "ocf://11111111-2222-3333-4444-555555555555"
    fridge = [
        {"anchor": anchor, "href": "/oic/d", "rt": ["oic.wk.d", "oic.d.refrigerator"], "eps": [{"ep": "coaps://[fe80::1]:49154"}]},
        {"anchor": anchor, "href": "/power/vs/0", "rt": ["x.com.samsung.da.power"], "eps": [{"ep": "coaps://[fe80::1]:49154"}]},
    ]
    tv = [{"anchor": "ocf://tv-1", "href": "/oic/d", "rt": ["oic.wk.d", "oic.d.tv"]}]
    bridge = [{"anchor": "ocf://br-1", "href": "/oic/d", "rt": ["oic.wk.d", "oic.d.bridge"]}]
    answers = [
        ("fe80::1%eth0", _answer(fridge), 6),
        ("192.168.1.20", _answer(fridge), 4),
        ("192.168.1.30", _answer(tv), 4),
        ("192.168.1.40", _answer(bridge), 4),
    ]
    found, seen = discovery.parse(answers)
    check("fridge found, IPv4 preferred", len(found) == 2 and any(d["host"] == "192.168.1.20" and d["kind"] == "koelkast" for d in found), str(found))
    check("tv counts as an appliance kind", any(d["kind"] == "tv" for d in found), str(found))
    check("bridge is not an appliance", all(d.get("kind") != "oic.d.bridge" for d in found) and not any("bridge" in str(d.get("kind")) for d in found), str(found))
    z = discovery.summarize(answers, seen, ["v6 OSError"], 2, 1)
    check("count: v4 3, v6 1", z["v4"] == 3 and z["v6"] == 1, str(z))
    check("no address in the count", not any(a in str(z) for a in ("192.168", "fe80")), str(z))


def test_openssl_reason() -> None:
    print("DIR-2207: OpenSSL's own words, and who sent the alert")
    from thuiswatts.samsung import dtls

    peer = "[('SSL routines', '', 'sslv3 alert handshake failure')]"
    ours = "[('SSL routines', '', 'wrong version number')]"
    check("the device's alert in words", dtls.openssl_text(peer) == "sslv3 alert handshake failure", str(dtls.openssl_text(peer)))
    check("a received alert is the device's", dtls.device_alert(peer) is True)
    check("our own OpenSSL error is not the device's", dtls.device_alert(ours) is False and dtls.openssl_text(ours) == "wrong version number")
    check("a timeout has no OpenSSL words", dtls.openssl_text("timeout") is None and dtls.device_alert("") is False)
    check("nothing but safe characters", dtls.openssl_text("[('x', '', 'a<b>c d')]") == "abc d", str(dtls.openssl_text("[('x', '', 'a<b>c d')]")))


async def test_identity_stays() -> None:
    print("DIR-2207: the stored identity is kept over a restart of HA (was: a new key every start)")
    import types as _types

    _, cert, key = generate_identity()
    check("the ACL uuid is read from the subject, not the base64 text", has_acl_uuid(cert.decode()) and "uuid:" not in cert.decode())
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes as _h, serialization as _s
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.x509.oid import NameOID as _N
    import datetime as _dt

    k = _ec.generate_private_key(_ec.SECP256R1())
    name = _x509.Name([_x509.NameAttribute(_N.COMMON_NAME, "0f0e0d0c-random")])
    now = _dt.datetime.now(_dt.timezone.utc)
    old = (_x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
           .serial_number(1).not_valid_before(now).not_valid_after(now + _dt.timedelta(days=1)).sign(k, _h.SHA256()))
    check("an identity from before DIR-2206 (random CN) is not kept", not has_acl_uuid(old.public_bytes(_s.Encoding.PEM)))
    check("no certificate, or garbage, is not kept", not has_acl_uuid(None) and not has_acl_uuid("not a pem"))

    stored: dict = {}

    class _Store:
        def __init__(self, *_a, **_k):
            pass

        async def async_load(self):
            return dict(stored) if stored else None

        async def async_save(self, data):
            stored.clear()
            stored.update(data)

    mod = _types.ModuleType("homeassistant.helpers.storage")
    mod.Store = _Store
    saved = {n: sys.modules.get(n) for n in ("homeassistant", "homeassistant.helpers", "homeassistant.helpers.storage")}
    sys.modules.setdefault("homeassistant", _types.ModuleType("homeassistant"))
    sys.modules.setdefault("homeassistant.helpers", _types.ModuleType("homeassistant.helpers"))
    sys.modules["homeassistant.helpers.storage"] = mod
    try:
        from thuiswatts.samsung.certificate import Identity

        a = Identity(None)
        await a.async_load()
        b = Identity(None)  # a restart of HA: a new Identity on the same storage
        await b.async_load()
        check("the same key after a restart", a._key_pem == b._key_pem and a._cert_pem == b._cert_pem)
        check("the same ACL uuid after a restart", a.uuid == b.uuid == SAMSUNG_CLIENT_UUID, f"{a.uuid} {b.uuid}")
    finally:
        for n, m in saved.items():
            if m is None:
                sys.modules.pop(n, None)
            else:
                sys.modules[n] = m


def test_maker() -> None:
    print("DIR-2207: the maker's name from the MAC, never the MAC itself")
    import tempfile
    from thuiswatts.samsung.manager import arp_macs, maker_of

    table = "IP address       HW type     Flags       HW address            Mask     Device\n"
    table += "192.168.1.20     0x1         0x2         8c:79:f5:01:02:03     *        eth0\n"
    table += "192.168.1.21     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write(table)
    macs = arp_macs(f.name)
    check("the ARP table read, an incomplete entry left out", macs == {"192.168.1.20": "8c:79:f5:01:02:03"}, str(macs))
    check("no ARP table: nothing", arp_macs("/does/not/exist") == {})
    names = {"8c:79:f5:01:02:03": "Samsung Electronics Co.,Ltd"}
    made = maker_of("8c:79:f5:01:02:03", names.get)
    check("the maker, in safe characters", made == "Samsung Electronics Co.Ltd", str(made))
    check("no MAC in what we report", "8c:79" not in str(made))
    check("a private (random) MAC names no maker", maker_of("da:a1:19:00:00:01", names.get) == "willekeurig")
    check("without the OUI table only that much", maker_of("8c:79:f5:01:02:03", None) is None)


async def test_cipher_retry() -> None:
    print("DIR-2207: a device that refuses our pinned cipher is tried once with the default list")
    w = FakeWasher(kind="droger", model="DV90T", name="Droger", power=True, ciphers="ECDHE-ECDSA-AES256-GCM-SHA384")
    port = await w.start()
    _, cert, key = generate_identity()
    mgr = _manager(cert, key, [("127.0.0.1", port)])
    try:
        await mgr.async_refresh()
        m = mgr.report()["machines"]
        check("read after the retry: a cipher matter", len(m) == 1 and m[0].get("di") and m[0].get("pr") == "cipher" and m[0].get("k") == "droger", str(m))
        check("the port goes along, never an address", m and m[0].get("p") == port and "127.0.0.1" not in str(m), str(m))
    finally:
        w.stop()


async def test_refuses_twice() -> None:
    print("DIR-2207: a device that refuses both tries says so, with OpenSSL's words")
    w = FakeWasher(kind="wasmachine", power=True, ciphers="PSK-AES128-CCM8")
    port = await w.start()
    _, cert, key = generate_identity()
    mgr = _manager(cert, key, [("127.0.0.1", port)])
    try:
        await mgr.async_refresh()
        m = mgr.report()["machines"]
        e = m[0] if m else {}
        check("refused, and refused again", e.get("s") == "weigert" and e.get("r") == "handshake_failure" and e.get("pr") == "weigert_ook", str(m))
        check("OpenSSL's words: the device sent the alert", "alert handshake failure" in str(e.get("ol")), str(e.get("ol")))
        check("port and maker field present, no address", e.get("p") == port and "fb" in e and "127.0.0.1" not in str(m), str(e))
    finally:
        w.stop()


def test_classic_profile() -> None:
    print("DIR-2207: our ClientHello is the classic DTLS 1.2 profile, one record (no 1.3 key share)")
    from thuiswatts.samsung import dtls

    _, cert, key = generate_identity()
    hello = dtls.client_hello(build_context(cert, key))
    records = [r for d in hello for r in dtls.split_records(d)]
    check("one datagram, one record", len(hello) == 1 and len(records) == 1, f"{len(hello)} datagrams, {len(records)} records")
    check("small: no DTLS 1.3 key share (SmartThings-Local #137: 1258 bytes in seven records)", sum(map(len, hello)) < 400, str(sum(map(len, hello))))
    plain = discovery.default_hello()
    check("a sweep without our identity sends the same profile", len(plain) == 1 and len(plain[0]) < 400, str([len(d) for d in plain]))


async def test_tizen_one_record() -> None:
    print("DIR-2207: every DTLS record in its own datagram, or TizenRT drops it (Joost's machines: handshake hangs)")
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine", power=True, tizen=True)
    port = await w.start()
    _, cert, key = generate_identity()
    mgr = _manager(cert, key, [("127.0.0.1", port)])
    try:
        await mgr.async_refresh()
        m = mgr.report()["machines"]
        check("read through a TizenRT-like device", len(m) == 1 and m[0].get("di") and m[0].get("k") == "wasmachine", str(m))
        check("it dropped nothing of ours", w.dropped == 0, f"dropped {w.dropped}")
    finally:
        w.stop()


async def test_trace_handshake() -> None:
    print("DIR-2207: a device that goes silent in the handshake: the report says how far it came")
    from thuiswatts.samsung import dtls, manager

    old = (dtls.HANDSHAKE_TIMEOUT, manager.CONNECT_TIMEOUT)
    dtls.HANDSHAKE_TIMEOUT, manager.CONNECT_TIMEOUT = 3.0, 6.0
    w = FakeWasher(kind="droger", power=True, quiet="handdruk")
    port = await w.start()
    _, cert, key = generate_identity()
    mgr = _manager(cert, key, [("127.0.0.1", port)])
    try:
        await mgr.async_refresh()
        m = mgr.report()["machines"]
        e = m[0] if m else {}
        check("onbereikbaar, timeout in the handshake", e.get("s") == "onbereikbaar" and e.get("r") == "timeout" and e.get("st") == "handdruk", str(e))
        check("the device's last message: ServerHelloDone", e.get("lb") == "ServerHelloDone", str(e.get("lb")))
        check("OpenSSL's state and the datagram counts", bool(e.get("ts")) and e.get("pi", 0) >= 1 and e.get("pu", 0) >= 2, str(e))
        check("no handshake time when it never finished", e.get("hd") is None, str(e.get("hd")))
    finally:
        dtls.HANDSHAKE_TIMEOUT, manager.CONNECT_TIMEOUT = old
        w.stop()


async def test_trace_read() -> None:
    print("DIR-2207: a device that finishes the handshake and then never answers CoAP")
    from thuiswatts.samsung import dtls, manager

    old = (dtls.HANDSHAKE_TIMEOUT, manager.CONNECT_TIMEOUT)
    dtls.HANDSHAKE_TIMEOUT, manager.CONNECT_TIMEOUT = 3.0, 4.0
    w = FakeWasher(kind="wasmachine", power=True, quiet="lezen")
    port = await w.start()
    _, cert, key = generate_identity()
    mgr = _manager(cert, key, [("127.0.0.1", port)])
    try:
        await mgr.async_refresh()
        m = mgr.report()["machines"]
        e = m[0] if m else {}
        check("stopped while reading /oic/res", e.get("s") == "onbereikbaar" and e.get("st") == "/oic/res", str(e))
        check("handshake done, with its time", isinstance(e.get("hd"), (int, float)) and e["hd"] < 3, str(e.get("hd")))
        check("the device's last message was its Finished", e.get("lb") == "Finished", str(e.get("lb")))
        check("no address in the entry", "127.0.0.1" not in str(e), str(e))
    finally:
        dtls.HANDSHAKE_TIMEOUT, manager.CONNECT_TIMEOUT = old
        w.stop()


async def _read_as(**modes) -> tuple[dict, FakeWasher]:
    """One machine that answers in this way, read through the manager; its report line and the fake."""
    from thuiswatts.samsung import manager

    old, manager.CONNECT_TIMEOUT = manager.CONNECT_TIMEOUT, 4.0
    w = FakeWasher(kind="wasmachine", model="WW90T554AAE", name="Wasmachine", power=True, tizen=True, cookie=True, **modes)
    port = await w.start()
    _, cert, key = generate_identity()
    mgr = _manager(cert, key, [("127.0.0.1", port)])
    try:
        await mgr.async_refresh()
        return (mgr.report()["machines"] or [{}])[0], w
    finally:
        manager.CONNECT_TIMEOUT = old
        w.stop()


def _is_read(e: dict) -> bool:
    return e.get("s") == "gekoppeld" and e.get("k") == "wasmachine" and e.get("aan") is True


async def test_blocks() -> None:
    print("DIR-2207-2: a long /oic/res in blocks, each block only under the token that opened it (Joost: timeout on /oic/res)")
    e, w = await _read_as(blocks=True)
    check("read", _is_read(e), str(e))
    res = [m for m in w.seen if m.path == "/oic/res"]
    check("more than one block, one token", len(res) > 2 and len({m.token for m in res}) == 1, str([(m.token.hex(), m.option_int(coap.BLOCK2)) for m in res]))
    check("another resource has another token", len({m.token for m in w.seen}) == len({m.path for m in w.seen}), str(len({m.token for m in w.seen})))


async def test_separate() -> None:
    print("DIR-2207-2: an empty ACK, then the answer as its own CON, sent twice")
    e, w = await _read_as(separate=True)
    check("read", _is_read(e), str(e))
    e, w = await _read_as(separate=True, blocks=True)
    check("read in blocks too: a repeated block is not taken for the next one", _is_read(e), str(e))
    check("no request sent twice after an ACK", len({m.mid for m in w.seen}) == len(w.seen), str(len(w.seen)))


async def test_late_separate() -> None:
    print("DIR-2207-2: after an empty ACK we wait, and do not send the request again")
    from thuiswatts.samsung import dtls

    session = dtls.DtlsSession("127.0.0.1", 1, build_context(*generate_identity()[1:]))
    sent: list[coap.Message] = []
    session._send = sent.append  # type: ignore[method-assign]
    task = asyncio.ensure_future(session.request(coap.Message(code=coap.GET).add(coap.URI_PATH, "x"), timeout=0.1))
    await asyncio.sleep(0.02)
    session._on_coap(coap.Message(type=coap.ACK, code=0, mid=sent[0].mid).encode())
    await asyncio.sleep(0.5)
    check("sent once", len(sent) == 1, str(len(sent)))
    session._on_coap(coap.Message(type=coap.CON, code=coap.CONTENT, mid=9, token=sent[0].token, payload=b"ja").encode())
    answer = await asyncio.wait_for(task, 1)
    check("the late answer is ours, and acknowledged", answer.payload == b"ja" and sent[-1].type == coap.ACK and sent[-1].mid == 9, str(sent[-1]))


async def test_ping() -> None:
    print("DIR-2207-2: a CoAP ping from the device gets a reset, and the answer after it is read")
    e, w = await _read_as(ping=True)
    check("read", _is_read(e), str(e))
    check("every ping answered", w.pongs >= len(w.seen) - 1 > 0, f"{w.pongs} of {len(w.seen)}")


async def test_accept_and_mtu() -> None:
    print("DIR-2207-2: every request asks for CBOR (Accept 60), and our records use the MTU")
    from thuiswatts.samsung import dtls

    sizes: list[int] = []
    flush = dtls.pack
    dtls.pack = lambda records: [sizes.append(len(r)) or r for r in flush(records)]
    try:
        _e, w = await _read_as()
    finally:
        dtls.pack = flush
    check("Accept 60 on every request", bool(w.seen) and all(m.option_int(coap.ACCEPT) == 60 for m in w.seen), str([m.options for m in w.seen][:2]))
    check("records larger than 256 bytes, none over the MTU", 256 < max(sizes) <= dtls.MTU, str(max(sizes)))


async def test_coap_report() -> None:
    print("DIR-2207-2: a failed read says what the device sent: type, code, ours or not, length")
    e, _w = await _read_as(stray=True)
    check("a message with another token", e.get("cn") == 1 and e.get("co") == [{"t": "CON", "c": "2.05", "k": False, "l": 47}], str(e))
    check("no address and no content", "127.0.0.1" not in str(e) and "xxx" not in str(e), str(e))
    e, _w = await _read_as(reset=True)
    check("a reset is a reason of its own, at once", e.get("r") == "reset" and e.get("co") == [{"t": "RST", "c": "0.00", "k": True, "l": 4}], str(e))


async def main() -> None:
    names = sys.argv[1:]
    if names:
        known = {n: f for n, f in globals().items() if n.startswith("test_")}
        if names == ["--list"]:
            print("\n".join(known))
            return
        for name in names:
            result = known[name]()
            if asyncio.iscoroutine(result):
                await result
        print(f"\n{PASS} ok, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    await test_blocks()
    await test_separate()
    await test_late_separate()
    await test_ping()
    await test_accept_and_mtu()
    await test_coap_report()
    test_codecs()
    test_classic_profile()
    await test_tizen_one_record()
    await test_trace_handshake()
    await test_trace_read()
    test_certificate()
    test_kind_map()
    await test_laundry()
    await test_state_only_in_device0()
    await test_without_device0()
    await test_refusal_reasons()
    await test_all_kinds()
    await test_per_ip()
    await test_manager_per_ip()
    await test_sweep_silent()
    await test_manager_reads_every_candidate()
    await test_manager_many_machines()
    test_openssl_reason()
    await test_identity_stays()
    test_maker()
    await test_cipher_retry()
    await test_refuses_twice()
    await test_discovery()
    test_parse()
    print(f"\n{PASS} ok, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


asyncio.run(asyncio.wait_for(main(), 150))
