"""Eufy P2P in our integration, headless (DIR-2223): the pure parts, then a whole session against a fake station over
UDP on this machine, from lookup to a JPEG made by ffmpeg. Run with the HA venv python (ffmpeg with libx264 and
libx265 on the path makes the test video).

The fake station is ours, written from the same reading of the example (mega-yfue eufy-sdk, read only), so this proves
our session speaks the wire format as we understood it: lookup, hole punch, acks, reordering, frames across datagrams,
level-1 and level-2, the RSA-sealed video head, units split in parts of 64000 bytes. A real camera is the proof."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from thuiswatts.eufy import p2p  # noqa: E402
from thuiswatts.eufy.beeld import LiveVoeding, begint_met_parameters, jpeg  # noqa: E402
from thuiswatts.eufy.kijken import Kijken  # noqa: E402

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


from eufy_station import ACCOUNT, DID, SERIAL, FakeStation, ecies_wrap, encode_conn, test_video  # noqa: E402

async def sessie_naar(station: FakeStation, poort: int, **kw) -> p2p.P2PSessie:
    async def cipher(cid: int):
        return {"ecc": station.ecc_hex()} if cid == 7 else None

    return p2p.P2PSessie(SERIAL, DID, lan="127.0.0.1", broadcast=False, lookup_poort=poort, account=ACCOUNT, ciphers=cipher, **kw)


async def eerste_jpeg(s: p2p.P2PSessie, max_s: float = 15) -> tuple[bytes | None, list[p2p.Beeld]]:
    gezien = []
    try:
        async with asyncio.timeout(max_s):
            while True:
                b = await s.beelden.get()
                gezien.append(b)
                if b.keyframe and (j := await jpeg("ffmpeg", b)):
                    return j, gezien
    except TimeoutError:
        return None, gezien


async def main() -> None:
    print("pure parts")
    servers = ["18.198.1.2", "p2p-eu.example.com"]
    check("app_conn decodes to the lookup hosts", p2p.lookup_servers(encode_conn(",".join(servers))) == servers)
    check("a broken app_conn gives no hosts", p2p.lookup_servers("not-valid!") == [] and p2p.lookup_servers(None) == [])
    check("did is 20 bytes", len(p2p.did_bytes(DID)) == 20 and p2p.did_bytes(DID)[8:12] == struct.pack(">I", 12345))
    check("level-1 key: serial tail and did part", p2p.level1_sleutel(SERIAL, DID) == b"4567890-012345-A")
    check("lan ip: newest private param wins", p2p.lan_ip({"params": [{"param_value": "192.168.1.5", "update_time": 1},
                                                                       {"param_value": "10.0.0.9", "update_time": 9},
                                                                       {"param_value": "8.8.8.8", "update_time": 99}],
                                                            "ip_addr": "192.168.86.2"}) == "10.0.0.9")
    check("lan ip: falls back to the record, never public", p2p.lan_ip({"ip_addr": "192.168.86.2"}) == "192.168.86.2" and p2p.lan_ip({"ip_addr": "84.1.2.3"}) is None)
    st = ec.generate_private_key(ec.SECP256R1())
    sleutel = os.urandom(32)
    gw = struct.pack("<H", 3) + b"\0\0" + ecies_wrap(sleutel + b"\x10" * 16, st.public_key())
    check("level-2 key from an ECC gateway answer", p2p.level2_ecc(gw, format(st.private_numbers().private_value, "064x")) == sleutel)
    check("level-2 with a wrong key fails closed", p2p.level2_ecc(gw, format(ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value, "064x")) != sleutel)
    rk = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    s16 = os.urandom(16)
    ct = rk.public_key().encrypt(s16, asym_padding.PKCS1v15())
    pem = rk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    check("level-2 ECB key from an RSA gateway answer", p2p.level2_rsa(struct.pack("<H", 4) + b"\0\0" + ct, pem) == s16)
    s = p2p.P2PSessie(SERIAL, DID)
    try:
        s.peer = ("127.0.0.1", 9)
        s._stuur_commando(1400, b"")  # a floodlight switch: never
        check("a command outside the allowlist is refused", False)
    except p2p.P2PFout as err:
        check("a command outside the allowlist is refused", err.reden == "commando-niet-toegestaan")
    check("the allowlist holds only gateway, media and ping", p2p.TOEGESTAAN == {1100, 1700, 1350, 1004, 1139, 1152})

    h264 = test_video("h264")
    h265 = test_video("h265")
    check("test video: H.264 units, first a keyframe", len(h264) >= 10 and p2p.codec_van(h264[0]) == "h264" and p2p.heeft_idr(h264[0], "h264"))
    check("test video: H.265 recognised as h265", p2p.codec_van(h265[0]) == "h265")
    check("an H.264 P-slice (0x41) is never taken for H.265", all(p2p.codec_van(u) in (None, "h264") for u in h264) and p2p.codec_van(b"\0\0\0\x01\x41\x9a\x00") is None)
    check("an H.265 slice says nothing; its keyframe says h265", all(p2p.codec_van(u) in (None, "h265") for u in h265))
    sam = p2p.Samensteller()
    groot = b"\0\0\0\x01" + bytes([0x65]) + os.urandom(150_000)
    kop = lambda n, key: struct.pack("<IB", n, key) + b"\0" + struct.pack("<H", 5) + b"\0\0" + struct.pack("<hhI", 640, 360, 1000) + b"\0" * 4  # noqa: E731
    delen = [groot[i:i + p2p.STUK] for i in range(0, len(groot), p2p.STUK)]
    uit = []
    for d in delen:
        uit += sam.push(kop(len(d), 1) + d, d)
    check("an access unit in parts of 64000 comes out whole", len(uit) == 1 and uit[0].data == groot)
    v = LiveVoeding()
    v.zet(p2p.Beeld(False, h264[1], 1, 1, "h264"))
    q = v.lezer()
    v.zet(p2p.Beeld(True, h264[0], 1, 1, "h264"))
    eerste = q.get_nowait()
    check("live feed starts a reader at a keyframe with 00 00 00 01 and SPS", eerste.startswith(b"\0\0\0\x01") and begint_met_parameters(eerste))

    print("session against a fake station (level 2 over ECC, RSA-sealed video)")
    station = FakeStation(h264, level2="ecc", schud=True)
    poort = await station.open()
    s = await sessie_naar(station, poort)
    route = await s.verbind(5)
    check("connects on the home network", route == "lan" and s.peer is not None)
    l2 = await s.level2(3)
    check("level 2 negotiated with the cipher's ECC key", l2 == "ja", l2)
    manier = s.start_live(0)
    check("start goes over level 2", manier == "l2")
    j, gezien = await eerste_jpeg(s)
    check("start JSON carries the account and our RSA key", station.start_json and station.start_json["data"]["accountId"] == ACCOUNT
          and len(station.start_json["data"]["encryptkey"]) == 256, str(station.start_json)[:120])
    check("start acknowledged", s.start_bevestigd.is_set())
    check("frames across datagrams, reordered, decrypted: a JPEG", j is not None and j[:3] == b"\xff\xd8\xff", f"{len(gezien)} units")
    check("units are H.264 at 1280x720", bool(gezien) and gezien[0].codec == "h264" and gezien[0].breedte == 1280)
    s.houd_live(0)
    s.stop_live(0)
    await asyncio.sleep(0.2)
    check("keepalive and stop reached the station", station.keepalives >= 1 and station.stops == 1, f"{station.keepalives}/{station.stops}")
    await s.sluit()
    await asyncio.sleep(0.1)
    check("close says END to the station", station.ended)
    check("only allowed commands went out", set(station.commands) <= p2p.TOEGESTAAN, str(set(station.commands)))
    station.close()

    print("session against a fake station (level 2 refused, clear H.265 video)")
    station = FakeStation(h265, level2="geweigerd", rsa_video=False)
    poort = await station.open()
    s = await sessie_naar(station, poort)
    await s.verbind(5)
    l2 = await s.level2(3)
    check("a refused level 2 is seen", l2 == "geweigerd", l2)
    check("start then goes as set-payload with our key", s.start_live(0) == "set-payload")
    j, gezien = await eerste_jpeg(s)
    check("set-payload start carries cmd 1003 and our key", station.start_cmd == p2p.CMD_SET_PAYLOAD and station.start_json["cmd"] == 1003
          and len(station.start_json["payload"]["key"]) == 256)
    check("clear H.265 becomes a JPEG", j is not None and gezien and gezien[-1].codec == "h265")
    await s.sluit()
    station.close()

    print("a camera behind a base or chime (route A, attached): set-payload over level 2")
    station = FakeStation(h264, level2="ecc")
    poort = await station.open()
    s = await sessie_naar(station, poort)
    await s.verbind(5)
    await s.level2(3)
    check("attached start goes over level 2 as set-payload", s.start_live(1, gekoppeld=True) == "basis-l2")
    j, _ = await eerste_jpeg(s)
    check("attached start reached the base as 1350 with our key", station.start_cmd == p2p.CMD_SET_PAYLOAD and station.start_json and len(json.dumps(station.start_json)) > 256, str(station.start_json)[:160])
    check("attached: a JPEG", j is not None)
    await s.sluit()
    station.close()
    station = FakeStation(h264, level2="geweigerd")
    poort = await station.open()
    s = await sessie_naar(station, poort)
    await s.verbind(5)
    await s.level2(3)
    try:
        s.start_live(1, gekoppeld=True)
        check("attached without a level-2 key is refused before anything is asked", False)
    except p2p.P2PFout as err:
        check("attached without a level-2 key is refused before anything is asked", err.reden == "geen-level2" and station.start_json is None)
    await s.sluit()
    station.close()

    print("no station at all")
    s = p2p.P2PSessie(SERIAL, DID, lan="127.0.0.1", broadcast=False, lookup_poort=9)
    try:
        await s.verbind(2)
        check("no answer ends with geen-verbinding", False)
    except p2p.P2PFout as err:
        check("no answer ends with geen-verbinding", err.reden == "geen-verbinding")

    print("a fresh picture through Kijken (the route of a tap)")
    station = FakeStation(h264, level2="ecc")
    poort = await station.open()

    class Cloud:
        p2p_info = {SERIAL: {"did": DID, "servers": [], "lan": "127.0.0.1", "beheerder": ACCOUNT, "kanaal": 0, "categorie": "eufy_security"}}
        auth = {"user_id": "gast-1", "account_user_id": "gast-1"}

        def eigen_ids(self):
            return {"gast-1"}

        async def dsk_sleutels(self, stations):
            return {sn: "DSKKEY" for sn in stations}

        async def ciphers(self, cid, beheerder, station_sn):
            return {"ecc": station.ecc_hex()} if cid == 7 and beheerder == ACCOUNT and station_sn == SERIAL else None

    veranderd = []
    k = Kijken(None, lambda: veranderd.append(1))  # type: ignore[arg-type]
    k.ffmpeg = "ffmpeg"
    apparaten = [{"id": SERIAL, "soort": "camera", "station": None}, {"id": "T8023X", "soort": "homebase", "station": None}]
    oud_init = p2p.P2PSessie.__init__

    def init(self, *a, **kw):  # the fake listens on its own port and the test network has no broadcast
        kw.update(lookup_poort=poort, broadcast=False)
        oud_init(self, *a, **kw)

    p2p.P2PSessie.__init__ = init
    cloud = Cloud()
    await k.meet(cloud, apparaten)
    m = k.meting.get(SERIAL) or {}
    check("measurement: per device yes/no, shared account seen", m == {"did": True, "servers": 0, "lan": True, "dsk": True, "beheerder": True, "gedeeld": True, "via": "zelf"}, str(m))
    check("measurement carries no value", "DSKKEY" not in json.dumps(k.meting) and DID not in json.dumps(k.meting) and "127.0.0.1" not in json.dumps(k.meting))
    geladen = {}
    gebeurd = []

    async def upload(fid, data):
        geladen[fid] = data
        return True

    async def gebeurtenis(serial, soort):
        item = {"id": "a" * 24, "apparaat": serial, "soort": soort, "foto": False}
        gebeurd.append(item)
        return item

    await k.foto(cloud, apparaten, SERIAL, upload, gebeurtenis)
    await asyncio.sleep(0.2)
    proef = k.proef.get(SERIAL) or {}
    check("fresh picture: uploaded as a JPEG event", proef.get("stap") == "ok" and gebeurd and gebeurd[0]["foto"] is True
          and next(iter(geladen.values()))[:3] == b"\xff\xd8\xff", json.dumps(proef))
    check("fresh picture report: route, level 2, codec, size, times", proef.get("route") == "lan" and proef.get("level2") == "ja"
          and proef.get("codec") == "h264" and proef.get("breedte") == 1280 and isinstance(proef.get("ms"), int) and proef.get("cipher") == "ja", json.dumps(proef))
    check("fresh picture stopped the stream and closed", station.stops == 1 and station.ended)
    await k.foto(cloud, apparaten, "T8023X", upload, gebeurtenis)
    check("a fresh picture of a base is refused", (k.proef.get("T8023X") or {}).get("stap") == "geen-camera")
    p2p.P2PSessie.__init__ = oud_init
    station.close()
    await asyncio.sleep(0.1)

    await live_vanzelf(h264)

    print(f"\n{PASS} ok, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


async def live_vanzelf(h264: list[bytes]) -> None:
    """DIR-2226: two cameras on their own stations live at once; one kept going by live_houd, the other ends by itself,
    and the kept one ends too once live_houd stops coming (nothing streams without someone watching)."""
    print("live by itself: two stations at once, kept going by live_houd")
    from thuiswatts.eufy import kijken as kmod
    from homeassistant.components.camera.webrtc import WebRTCAnswer

    oud = (kmod.LIVE_MAX, kmod.HOUD_TOT, kmod.LIVE_HARD)
    kmod.LIVE_MAX, kmod.HOUD_TOT, kmod.LIVE_HARD = 2, 2, 8
    tweede, did2 = "T8224P9876543210", "EUPRAKM-654321-ZYXWV"
    stations = {SERIAL: FakeStation(h264, level2="ecc", herhaal=True, fps=15),
                tweede: FakeStation(h264, level2="ecc", herhaal=True, fps=15, serial=tweede, did=did2)}
    poorten = {sn: await st.open() for sn, st in stations.items()}
    oud_init = p2p.P2PSessie.__init__

    def init(self, station_sn, *a, **kw):
        kw.update(lookup_poort=poorten[station_sn], broadcast=False)
        oud_init(self, station_sn, *a, **kw)

    p2p.P2PSessie.__init__ = init

    class Cloud:
        p2p_info = {SERIAL: {"did": DID, "servers": [], "lan": "127.0.0.1", "beheerder": ACCOUNT, "kanaal": 0},
                    tweede: {"did": did2, "servers": [], "lan": "127.0.0.1", "beheerder": ACCOUNT, "kanaal": 0}}

        def eigen_ids(self):
            return {"gast-1"}

        async def dsk_sleutels(self, sns):
            return {sn: "DSKKEY" for sn in sns}

        async def ciphers(self, cid, beheerder, station_sn):
            return {"ecc": stations[station_sn].ecc_hex()} if cid == 7 else None

    class Hass:
        def async_create_background_task(self, coro, naam):
            return asyncio.get_running_loop().create_task(coro)

        def async_create_task(self, coro):
            return asyncio.get_running_loop().create_task(coro)

    class Camera:
        def __init__(self):
            self.aanbod, self.dicht = 0, 0

        async def async_handle_async_webrtc_offer(self, sdp, sessie_id, bericht):
            self.aanbod += 1
            bericht(WebRTCAnswer("v=0 antwoord"))

        def close_webrtc_session(self, sessie_id):
            self.dicht += 1

    camera = {SERIAL: Camera(), tweede: Camera()}
    k = Kijken(Hass(), lambda: None)  # type: ignore[arg-type]
    k.camera = camera.get
    berichten: list[dict] = []

    async def signaal(b):
        berichten.append(b)

    k.signaal = signaal
    cloud = Cloud()
    apparaten = [{"id": SERIAL, "soort": "camera", "station": None}, {"id": tweede, "soort": "deurbel", "station": None}]
    sdp = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n"
    check("two cameras start live", k.start_live(cloud, apparaten, SERIAL, sdp, "sessie-aaaa1") is None
          and k.start_live(cloud, apparaten, tweede, sdp, "sessie-bbbb2") is None)
    for _ in range(100):
        if all(c.aanbod for c in camera.values()):
            break
        await asyncio.sleep(0.1)
    check("both go2rtc offers made, at the same time (one live per station)", all(c.aanbod == 1 for c in camera.values())
          and len(k.lives_rapport()) == 2, json.dumps(k.lives_rapport()))
    for _ in range(5):  # the camera page stays open for 5 s: live_houd every second for the first camera only
        check("live_houd keeps a running live", k.houd_live("sessie-aaaa1") is None) if _ == 0 else k.houd_live("sessie-aaaa1")
        await asyncio.sleep(1)
    eind = {b["sessie"]: b["reden"] for b in berichten if b["soort"] == "einde"}
    check("the live without live_houd ended by itself after LIVE_MAX", eind.get("sessie-bbbb2") == "klaar-45s", json.dumps(eind))
    check("the kept live still runs after more than LIVE_MAX", "sessie-aaaa1" not in eind and SERIAL in k.lives)
    for _ in range(60):  # the page closed: no live_houd any more
        if any(b["soort"] == "einde" and b["sessie"] == "sessie-aaaa1" for b in berichten):
            break
        await asyncio.sleep(0.1)
    eind = {b["sessie"]: b["reden"] for b in berichten if b["soort"] == "einde"}
    proef = k.proef.get(SERIAL) or {}
    check("without live_houd the kept live ends too: niemand-kijkt", eind.get("sessie-aaaa1") == "niemand-kijkt", json.dumps(eind))
    check("the try reports go2rtc's answer time, the seconds watched and the keeps", isinstance(proef.get("antwoord_ms"), int)
          and proef.get("kijk_s", 0) >= 5 and proef.get("verlengd") == 5, json.dumps(proef))
    check("each camera got its stop and its go2rtc session was closed", all(st.stops >= 1 for st in stations.values())
          and all(c.dicht == 1 for c in camera.values()) and not k.lives)
    check("a live_houd for a live that ended is refused", k.houd_live("sessie-aaaa1") == "no live with this session")
    p2p.P2PSessie.__init__ = oud_init
    kmod.LIVE_MAX, kmod.HOUD_TOT, kmod.LIVE_HARD = oud
    for st in stations.values():
        st.close()
    await asyncio.sleep(0.1)


if __name__ == "__main__":
    asyncio.run(main())
