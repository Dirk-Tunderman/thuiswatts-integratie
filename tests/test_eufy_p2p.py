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


SERIAL = "T8134P1234567890"
DID = "EUPRAKM-012345-ABCDE"
ACCOUNT = "beheerder-abc"


# ---- test-side helpers (the station's side of the protocol) ----
def encode_conn(tekst: str) -> str:
    """The inverse of lookup_servers, to build an app_conn string."""
    data = tekst.encode()
    uit = []
    for i, b in enumerate(data):
        z = 0x39
        for j in range(i):
            z ^= data[j]
        v = z ^ p2p._LOOKUP_TABEL[i % len(p2p._LOOKUP_TABEL)] ^ b
        uit.append(chr(65 + (v >> 4)) + chr(65 + (v & 0x0F)))
    return "".join(uit)


def ecies_wrap(plain48: bytes, station_pub: ec.EllipticCurvePublicKey) -> bytes:
    eph = ec.generate_private_key(ec.SECP256R1())
    k = p2p._kdf(eph.exchange(ec.ECDH(), station_pub), 48)
    iv = os.urandom(16)
    e = Cipher(algorithms.AES(k[:16]), modes.CBC(iv)).encryptor()
    ct = e.update(plain48) + e.finalize()
    pub = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    return pub + iv + ct


def test_video(codec: str, frames: int = 12) -> list[bytes]:
    """A real H.264 or H.265 stream from ffmpeg's test source, as access units (Annex-B)."""
    enc = ["-c:v", "libx264", "-g", "6", "-bf", "0", "-x264-params", "aud=0"] if codec == "h264" else ["-c:v", "libx265", "-g", "6", "-bf", "0", "-x265-params", "log-level=none"]
    out = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=1280x720:rate=10",
                          "-frames:v", str(frames), *enc, "-f", "hevc" if codec == "h265" else "h264", "pipe:1"], capture_output=True, check=True).stdout
    starts = []
    i = 0
    while (j := out.find(b"\0\0\x01", i)) >= 0:
        s = j - 1 if j > 0 and out[j - 1] == 0 else j
        starts.append((s, j + 3))
        i = j + 3
    units: list[bytes] = []
    cur_start = None
    has_slice = False
    for idx, (s, p) in enumerate(starts):
        b = out[p]
        if codec == "h264":
            t = b & 0x1F
            param, slice_ = t in (7, 8, 6, 9), t in (1, 5)
            first = t in (1, 5) and (out[p + 1] & 0x80)
        else:
            t = (b >> 1) & 0x3F
            param, slice_ = t in (32, 33, 34, 35, 39), t < 32
            first = slice_ and (out[p + 2] & 0x80)
        if cur_start is None:
            cur_start = s
        elif (param and has_slice) or (slice_ and first and has_slice):
            units.append(out[cur_start:s])
            cur_start, has_slice = s, False
        if slice_:
            has_slice = True
    if cur_start is not None:
        units.append(out[cur_start:])
    return units


class FakeStation:
    """Answers lookup and hole punch, keys level 2 (ECC, cipher 7) or refuses it, then streams video on a start."""

    def __init__(self, units: list[bytes], *, level2: str = "ecc", rsa_video: bool = True, schud: bool = False) -> None:
        self.units = units
        self.level2 = level2
        self.rsa_video = rsa_video
        self.schud = schud
        self.ecc = ec.generate_private_key(ec.SECP256R1())
        self.l2 = os.urandom(32)
        self.level1 = p2p.level1_sleutel(SERIAL, DID)
        self.start_json: dict | None = None
        self.start_cmd: int | None = None
        self.stops = 0
        self.keepalives = 0
        self.commands: list[int] = []
        self.data_t = None
        self.peer = None
        self.vseq = 0
        self.cseq = 0
        self.ended = False

    def ecc_hex(self) -> str:
        return format(self.ecc.private_numbers().private_value, "064x")

    async def open(self) -> int:
        loop = asyncio.get_running_loop()
        station = self

        class Lookup(asyncio.DatagramProtocol):
            def connection_made(self, t):
                self.t = t

            def datagram_received(self, data, addr):
                if data[:2] == p2p.LOCAL_LOOKUP:
                    station.data_t.sendto(p2p.bericht(p2p.LOCAL_LOOKUP_RESP, b"\0" * 20), addr)

        class Data(asyncio.DatagramProtocol):
            def connection_made(self, t):
                station.data_t = t

            def datagram_received(self, data, addr):
                station.ontvang(data, addr)

        self.lookup_t, _ = await loop.create_datagram_endpoint(Lookup, local_addr=("127.0.0.1", 0))
        await loop.create_datagram_endpoint(Data, local_addr=("127.0.0.1", 0))
        return self.lookup_t.get_extra_info("sockname")[1]

    def close(self) -> None:
        self.lookup_t.close()
        self.data_t.close()

    def frame(self, cmd: int, payload: bytes, *, sign: int = 0, version: int = 1, kanaal: int = 0) -> bytes:
        return p2p.MAGIC + struct.pack("<HI", cmd, len(payload)) + bytes([version, 0, kanaal, sign, 0, 0]) + payload

    def stuur_data(self, soort: int, frame: bytes) -> None:
        if soort == p2p.T_VIDEO:
            seq = self.vseq
            self.vseq += 1
        else:
            seq = self.cseq
            self.cseq += 1
        self.data_t.sendto(p2p.bericht(p2p.DATA, bytes([0xD1, soort]) + struct.pack(">H", seq) + frame), self.peer)

    def ontvang(self, data: bytes, addr) -> None:
        k = data[:2]
        if k == p2p.CHECK_CAM:
            self.peer = addr
            self.data_t.sendto(p2p.bericht(p2p.CAM_ID, b"\0" * 20), addr)
        elif k == p2p.PING:
            self.data_t.sendto(p2p.bericht(p2p.PONG), addr)
        elif k == p2p.END:
            self.ended = True
        elif k == p2p.DATA:
            body = data[4:]
            seq = struct.unpack_from(">H", body, 2)[0]
            self.data_t.sendto(p2p.bericht(p2p.ACK, bytes([0xD1, 0]) + struct.pack(">HH", 1, seq)), addr)
            frame = body[4:]
            cmd = struct.unpack_from("<H", frame, 4)[0]
            self.commands.append(cmd)
            lijf = frame[6:]
            n, magic, kanaal, sign = struct.unpack_from("<H", lijf, 0)[0], lijf[4:6], lijf[6], lijf[7]
            inhoud = lijf[10:10 + n]
            if cmd == p2p.CMD_GATEWAYINFO:
                self.gateway()
            elif cmd in (p2p.CMD_CONTROL_PAYLOAD, p2p.CMD_SET_PAYLOAD):
                if sign == 8:
                    plat = AESGCM(self.l2).decrypt(inhoud[16:28], inhoud[32:] + inhoud[:16], p2p.GCM_AAD)
                elif sign == 1:
                    plat = p2p.ecb(self.level1, inhoud, uit=True).rstrip(b"\0")
                else:
                    plat = inhoud
                if self.start_json is None:
                    self.start_json = json.loads(plat)
                    self.start_cmd = cmd
                    asyncio.get_running_loop().create_task(self.stream())
            elif cmd == p2p.CMD_STREAM_KEEPALIVE:
                self.keepalives += 1
            elif cmd == p2p.CMD_STOP_REALTIME_MEDIA:
                self.stops += 1

    def gateway(self) -> None:
        if self.level2 == "geweigerd":
            gw = struct.pack("<i", -103)
        else:
            gw = struct.pack("<H", 7) + b"\0\0" + ecies_wrap(self.l2 + b"\x10" * 16, self.ecc.public_key())
        self.stuur_data(p2p.T_DATA, self.frame(p2p.CMD_GATEWAYINFO, p2p.ecb(self.level1, p2p.nul_pad(gw)), sign=1, version=8))

    def video_frames(self, unit: bytes, nr: int, key: bool, modulus: int | None) -> list[bytes]:
        uit = []
        delen = [unit[i:i + p2p.STUK] for i in range(0, len(unit), p2p.STUK)]
        for d in delen:
            kop = struct.pack("<IB", len(d), 1 if key else 0) + b"\0" + struct.pack("<H", nr) + b"\0\0" + struct.pack("<hhI", 1280, 720, nr * 100) + b"\0" * 4
            if self.rsa_video and modulus and len(d) >= 128:
                aes = os.urandom(16)
                pub = rsa.RSAPublicNumbers(65537, modulus).public_key()
                wrapped = pub.encrypt(aes, asym_padding.PKCS1v15())
                payload = kop + wrapped + b"\0" + p2p.ecb(aes, d[:128]) + d[128:]
                uit.append(self.frame(p2p.CMD_VIDEO_FRAME, payload, sign=1))
            else:
                uit.append(self.frame(p2p.CMD_VIDEO_FRAME, kop + d, sign=0))
        return uit

    async def stream(self) -> None:
        d = self.start_json.get("data") or self.start_json.get("payload") or {}
        mod_hex = d.get("encryptkey") or d.get("key")
        modulus = int(mod_hex, 16) if mod_hex else None
        for nr, unit in enumerate(self.units):
            if self.ended or self.data_t.is_closing():
                return
            key = p2p.heeft_idr(unit, p2p.codec_van(unit) or "h264") or p2p.codec_van(unit) is not None
            for fr in self.video_frames(unit, nr, key, modulus):
                stukken = [fr[i:i + 1000] for i in range(0, len(fr), 1000)]
                if self.schud and len(stukken) > 3:
                    stukken[1], stukken[2] = stukken[2], stukken[1]  # out of order: the session must hold and reorder
                    seqs = [self.vseq + i for i in range(len(stukken))]
                    seqs[1], seqs[2] = seqs[2], seqs[1]
                    for s, st in zip(seqs, stukken):
                        self.data_t.sendto(p2p.bericht(p2p.DATA, bytes([0xD1, p2p.T_VIDEO]) + struct.pack(">H", s) + st), self.peer)
                    self.vseq += len(stukken)
                else:
                    for st in stukken:
                        self.stuur_data(p2p.T_VIDEO, st)
            await asyncio.sleep(0.01)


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

    print(f"\n{PASS} ok, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    asyncio.run(main())
