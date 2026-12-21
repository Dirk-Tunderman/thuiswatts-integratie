"""A stand-in Eufy station for tests (DIR-2223): answers the P2P lookup and hole punch, keys level 2 (ECC, cipher 7) or
refuses it, and streams real H.264 or H.265 (from ffmpeg's test source) after a start, RSA-sealed as a camera does.
Written from our reading of the example (mega-yfue eufy-sdk, read only). Used by tests/test_eufy_p2p.py in process,
and by tests/eufy_fake.py over real UDP for the throwaway Home Assistant (tests/ha/eufy-wegwerp.mjs in smart-home)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "custom_components"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from thuiswatts.eufy import p2p  # noqa: E402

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

    def __init__(self, units: list[bytes], *, level2: str = "ecc", rsa_video: bool = True, schud: bool = False,
                 herhaal: bool = False, fps: float = 0, serial: str = SERIAL, did: str = DID) -> None:
        self.herhaal = herhaal  # keep streaming (looping the units) until stop or END, as a camera does
        self.fps = fps
        self.units = units
        self.level2 = level2
        self.rsa_video = rsa_video
        self.schud = schud
        self.ecc = ec.generate_private_key(ec.SECP256R1())
        self.l2 = os.urandom(32)
        self.level1 = p2p.level1_sleutel(serial, did)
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

    async def open(self, *, host: str = "127.0.0.1", poort: int = 0, een_socket: bool = False) -> int:
        """Listen; with een_socket the lookup and the data share one UDP port (through a NAT that only lets answers back
        from the port that was asked, like Podman's gvproxy on a Mac)."""
        loop = asyncio.get_running_loop()
        station = self
        if een_socket:
            class Een(asyncio.DatagramProtocol):
                def connection_made(self, t):
                    station.data_t = t

                def datagram_received(self, data, addr):
                    if data[:2] == p2p.LOCAL_LOOKUP:
                        station.data_t.sendto(p2p.bericht(p2p.LOCAL_LOOKUP_RESP, b"\0" * 20), addr)
                    else:
                        station.ontvang(data, addr)

            await loop.create_datagram_endpoint(Een, local_addr=(host, poort))
            self.lookup_t = self.data_t
            return self.data_t.get_extra_info("sockname")[1]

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
        if self.data_t is not self.lookup_t:
            self.data_t.close()

    def opnieuw(self) -> None:
        """Ready for the next session (a stand-in that serves several taps); what it received stays counted."""
        self.start_json = self.start_cmd = self.peer = None
        self.vseq = self.cseq = 0
        self.starts = getattr(self, "starts", 0)
        self.ended = False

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
            if self.herhaal:
                self.opnieuw()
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
                    self.starts = getattr(self, "starts", 0) + 1
                    self.start_json = json.loads(plat)
                    self.start_cmd = cmd
                    asyncio.get_running_loop().create_task(self.stream())
            elif cmd == p2p.CMD_STREAM_KEEPALIVE:
                self.keepalives += 1
            elif cmd == p2p.CMD_STOP_REALTIME_MEDIA:
                self.stops += 1
                self.gestopt = True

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
        self.gestopt = False
        nr0 = 0
        while True:
            await self._stream_eens(nr0)
            nr0 += len(self.units)
            if not self.herhaal or self.ended or self.gestopt or self.data_t.is_closing():
                return

    async def _stream_eens(self, nr0: int) -> None:
        d = self.start_json.get("data") or self.start_json.get("payload") or {}
        mod_hex = d.get("encryptkey") or d.get("key")
        modulus = int(mod_hex, 16) if mod_hex else None
        for nr, unit in enumerate(self.units, start=nr0):
            if self.ended or self.gestopt or self.data_t.is_closing() or self.peer is None:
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
            await asyncio.sleep(1 / self.fps if self.fps else 0.01)


