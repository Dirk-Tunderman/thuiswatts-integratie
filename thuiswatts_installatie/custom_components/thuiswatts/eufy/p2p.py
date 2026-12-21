"""Eufy P2P (ThroughTek PPCS over UDP) to ONE station, only to WATCH: a fresh picture or a short live view (DIR-2223).

Our own code (P8). Read as an example, never installed, cloned or run: the mega-yfue eufy-sdk, src/transport/p2p/
codec.ts, p2p-session.ts, video.ts, live-stream.ts, annexb.ts and command-router.ts (commit 0e43175, 27-11-2026).

What it does: find the station (on the home network by broadcast or its known address, else through Eufy's lookup
servers with the station's DSK key, else through an Eufy relay), keep the path alive, ask for the realtime picture,
and turn the video frames into an H.264 or H.265 elementary stream (Annex-B).

What it never does: change anything on a camera, doorbell, chime or HomeBase. Every DATA command this module can send
is in TOEGESTAAN, checked in one place (_stuur_commando): the gateway question that opens a session, starting,
keeping and stopping the realtime picture, and the empty answer to the station's own ping. There is no write of a
setting, no talkback, no siren, no lock, no recording download.

The ciphers (AES-ECB for level 1 and the video head, a 1024-bit RSA key offered for the video key) are Eufy's own
protocol, not our choice: the station speaks only these. The picture stays on the home network or Eufy's relay.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import socket
import struct
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_LOGGER = logging.getLogger(__name__)

# ---- wire constants (codec.ts) ----
LOOKUP_POORT = 32108
SERVER_POORT = 32100
MAGIC = b"XZYH"
HEADER = 16  # the data-frame header after "XZYH" counts in it: magic(4) cmd(2) len(4) version(1) ?(1) ch(1) sign(1) type(1) ?(1)

LOCAL_LOOKUP = b"\xf1\x30"
LOOKUP_WITH_KEY = b"\xf1\x26"
LOOKUP_WITH_KEY2 = b"\xf1\x6a"
RLY_HELLO = b"\xf1\x70"
RLY_PORT = b"\xf1\x72"
RLY_REQ = b"\xf1\x80"
RLY_PKT = b"\xf1\x83"
CHECK_CAM = b"\xf1\x41"
PING = b"\xf1\xe0"
PONG = b"\xf1\xe1"
DATA = b"\xf1\xd0"
ACK = b"\xf1\xd1"
END = b"\xf1\xf0"
# answers
LOCAL_LOOKUP_RESP = b"\xf1\x41"
LOOKUP_ADDR = b"\xf1\x40"
LIST_REQ_ACK = b"\xf1\x69"
RLY_HELLO_ACK = b"\xf1\x71"
RLY_PORT_ACK = b"\xf1\x73"
RLY_REQ_ACK = b"\xf1\x81"
RLY_TO = b"\xf1\x82"
CAM_ID = b"\xf1\x42"
P2P_REQ_ACK = b"\xf1\x21"
CAM_ADDR = b"\xf1\x43"
RLY_RDY = b"\xf1\x84"

T_DATA, T_VIDEO, T_CONTROL, T_BINARY = 0, 1, 2, 3

# ---- commands (p2p-session.ts) ----
CMD_START_LIVE = 1000
CMD_START_REALTIME_MEDIA = 1003
CMD_STOP_REALTIME_MEDIA = 1004
CMD_GATEWAYINFO = 1100
CMD_STREAM_KEEPALIVE = 1139
CMD_GET_DEVICE_PING = 1152
CMD_VIDEO_FRAME = 1300
CMD_AUDIO_FRAME = 1301
CMD_SET_PAYLOAD = 1350
CMD_CONTROL_PAYLOAD = 1700
STATION_KANAAL = 255
# the only DATA commands this module sends; CMD_SET_PAYLOAD and CMD_CONTROL_PAYLOAD only carry a media start or stop
TOEGESTAAN = frozenset({CMD_GATEWAYINFO, CMD_CONTROL_PAYLOAD, CMD_SET_PAYLOAD, CMD_STOP_REALTIME_MEDIA,
                        CMD_STREAM_KEEPALIVE, CMD_GET_DEVICE_PING})
MEDIA_SUB = frozenset({CMD_START_LIVE, CMD_START_REALTIME_MEDIA, CMD_STOP_REALTIME_MEDIA})

GCM_AAD = b"eufy security"
LEVEL2_SEQ_BASE = 0x01020300
START_TYPE_L1, START_TYPE_L2 = 11, 10
GATEWAY_GEWEIGERD = -103

# ---- timing ----
HARTSLAG = 5.0
LOOKUP_ELKE = 1.0
VERBIND_MAX = 30.0  # seconds; the example waits 45, a battery camera that answers does so within seconds
RELAIS_NA = 24  # acknowledged lookup rounds before trying a relay
RELAIS_KOPIEEN = 4
PROBES = 7
START_HERHAAL = 0.15
START_MAX = 3.0
HOUD_ELKE = 3.0
GAT_WACHT = {T_VIDEO: 0.7}
GAT_WACHT_ANDERS = 0.25
GAT_MAX = 128
TERUG = 0x8000
OUD = 1024
ONTVANG_BUFFER = 4 * 1024 * 1024
STUK = 64000  # a station sends a larger access unit in parts of exactly this length
BEELD_MAX = 2 * 1024 * 1024  # one access unit; a larger one is dropped


class P2PFout(Exception):
    """Why a session ended without a picture, as a short code for the report (never an address or a key)."""

    def __init__(self, reden: str) -> None:
        super().__init__(reden)
        self.reden = reden


Adres = tuple[str, int]


# ---- pure helpers ----
def bericht(soort: bytes, inhoud: bytes = b"") -> bytes:
    return soort + struct.pack(">H", len(inhoud)) + inhoud


def _vast(tekst: str, n: int) -> bytes:
    b = tekst.encode()
    size = n if len(b) < n else -(-len(b) // n) * n
    return b.ljust(size, b"\0")


def did_bytes(did: str) -> bytes:
    """EUPRCAM-123456-ABCDE as 20 bytes: prefix(8) number(4 BE) suffix(8)."""
    a = did.split("-")
    if len(a) != 3 or not a[1].isdigit():
        raise P2PFout("did")
    return _vast(a[0], 8)[:8] + struct.pack(">I", int(a[1])) + _vast(a[2], 8)[:8]


def level1_sleutel(serial: str, did: str) -> bytes:
    """The level-1 AES-128 key, from the serial and the P2P id alone (codec.ts p2pCommandEncryptionKey)."""
    i = did.find("-")
    return (serial[-7:] + did[i:i + 9]).encode()[:16].ljust(16, b"\0")


_LOOKUP_TABEL = bytes.fromhex("4959433db5bf6da347534f6165e371e9677f02030badb3892b2f35c16b8b959711e5a70deff1050783fb9d3bc5c713171d1f2529d3df")


def lookup_servers(conn: str | None) -> list[str]:
    """A station's app_conn / p2p_conn string decoded into Eufy's lookup server hosts (codec.ts decodeP2PCloudIPs)."""
    if not conn or not isinstance(conn, str):
        return []
    data = conn.split(":")[0]
    if len(data) % 2 or not data.isalpha() or not data.isupper():
        return []
    uit = bytearray(len(data) // 2)
    for i in range(len(uit)):
        z = 0x39
        for j in range(i):
            z ^= uit[j]
        x = ord(data[i * 2 + 1]) - 65
        y = (ord(data[i * 2]) - 65) * 0x10
        uit[i] = (z ^ _LOOKUP_TABEL[i % len(_LOOKUP_TABEL)] ^ (x + y)) & 0xFF
    try:
        tekst = uit.decode("utf-8")
    except UnicodeDecodeError:
        return []
    return [h for h in tekst.split(",") if h and all(c.isalnum() or c in ".-" for c in h)]


def prive_ip(v: Any) -> str | None:
    if not isinstance(v, str):
        return None
    try:
        ip = ipaddress.IPv4Address(v)
    except ValueError:
        return None
    return v if ip.is_private and not ip.is_loopback and not ip.is_link_local else None


def lan_ip(raw: dict[str, Any]) -> str | None:
    """The freshest private address of a station from its cloud record (lan-ip.ts): a param newest first, then the
    record's own fields, which may be stale since pairing."""
    beste: tuple[int, str] | None = None
    for p in raw.get("params") or []:
        if isinstance(p, dict) and (ip := prive_ip(p.get("param_value"))):
            t = p.get("update_time") if isinstance(p.get("update_time"), int) else 0
            if beste is None or t > beste[0]:
                beste = (t, ip)
    if beste:
        return beste[1]
    for k in ("local_ip", "ip_addr"):
        if ip := prive_ip(raw.get(k)):
            return ip
    return None


def _adres_bytes(host: str, poort: int) -> bytes:
    o = [int(x) for x in host.split(".")]
    return struct.pack(">H", 2) + struct.pack("<H", poort) + bytes([o[3], o[2], o[1], o[0]]) + b"\0" * 8


def _lees_adres(buf: bytes, at: int) -> Adres:
    return f"{buf[at + 7]}.{buf[at + 6]}.{buf[at + 5]}.{buf[at + 4]}", struct.unpack_from("<H", buf, at + 2)[0]


def ecb(key: bytes, data: bytes, *, uit: bool = False) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    x = c.decryptor() if uit else c.encryptor()
    return x.update(data) + x.finalize()


def nul_pad(data: bytes) -> bytes:
    n = 16 if len(data) < 16 else -(-len(data) // 16) * 16
    return data.ljust(n, b"\0")


def commando_kop(seq: int, cmd: int, soort: int = T_DATA) -> bytes:
    return bytes([0xD1, soort]) + struct.pack(">H", seq & 0xFFFF) + MAGIC + struct.pack("<H", cmd)


def leeg_lijf(kanaal: int = STATION_KANAAL) -> bytes:
    return b"\0\0\0\0\x01\0" + bytes([kanaal & 0xFF, 0]) + b"\0\0"


def ruw_lijf(data: bytes, kanaal: int = 0, sign: int = 0, magic: tuple[int, int] = (1, 0), stroom: int = 0) -> bytes:
    return struct.pack("<H", len(data)) + b"\0\0" + bytes([magic[0] & 0xFF, magic[1] & 0xFF, kanaal & 0xFF, sign & 0xFF, stroom & 0xFF, 0]) + data


def int_tekst_lijf(waarde: int, sub: int, tekst: str, kanaal: int) -> bytes:
    body = struct.pack("<II", sub & 0xFFFFFFFF, waarde & 0xFFFFFFFF) + (_vast(tekst, 128) if tekst else b"")
    return ruw_lijf(body, kanaal, 0)


@dataclass
class Kop:
    cmd: int
    lengte: int
    versie: int
    kanaal: int
    sign: int
    soort: int


def lees_kop(frame: bytes) -> Kop:
    return Kop(struct.unpack_from("<H", frame, 4)[0], struct.unpack_from("<I", frame, 6)[0], frame[10], frame[12], frame[13], frame[14])


# ---- level-2 crypto (codec.ts) ----
def _kdf(gedeeld: bytes, n: int) -> bytes:
    label = b"ECIES"
    uit, t = b"", label
    while len(uit) < n:
        t = hmac.new(gedeeld, t, hashlib.sha256).digest()
        uit += hmac.new(gedeeld, t + label, hashlib.sha256).digest()
    return uit[:n]


def ecies_open(envelop: bytes, ecc_hex: str, *, met_mac: bool = False, pkcs7: bool = False) -> bytes | None:
    try:
        if len(envelop) < 33 + 16 + 48 + (32 if met_mac else 0):
            return None
        priv = ec.derive_private_key(int(ecc_hex, 16), ec.SECP256R1())
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), envelop[:33])
        k = _kdf(priv.exchange(ec.ECDH(), peer), 48)
        iv, ct = envelop[33:49], envelop[49:97]
        if met_mac and not hmac.compare_digest(hmac.new(k[16:48], envelop[33:97], hashlib.sha256).digest(), envelop[97:129]):
            return None
        d = Cipher(algorithms.AES(k[:16]), modes.CBC(iv)).decryptor()
        plat = d.update(ct) + d.finalize()
        if pkcs7 and 1 <= plat[-1] <= 16 and plat.endswith(bytes([plat[-1]]) * plat[-1]):
            plat = plat[:-plat[-1]]
        return plat
    except (ValueError, TypeError):
        return None


def level2_ecc(gw: bytes, ecc_hex: str) -> bytes | None:
    plat = ecies_open(gw[4:4 + 129], ecc_hex)
    return plat[:32] if plat and len(plat) >= 32 else None


def level2_rsa(gw: bytes, rsa_sleutel: str) -> bytes | None:
    """The 16-byte level-2 key RSA-sealed in a gateway answer, PKCS#1 v1.5 checked by hand (fails closed)."""
    try:
        if "-----BEGIN" in rsa_sleutel:
            key = serialization.load_pem_private_key(rsa_sleutel.encode(), None)
        else:
            import base64

            key = serialization.load_der_private_key(base64.b64decode(rsa_sleutel), None)
        if not isinstance(key, rsa.RSAPrivateKey):
            return None
        n = key.private_numbers().public_numbers.n
        d = key.private_numbers().d
        lengte = (key.key_size + 7) // 8
        if len(gw) < 4 + lengte:
            return None
        blok = pow(int.from_bytes(gw[4:4 + lengte], "big"), d, n).to_bytes(lengte, "big")
        if blok[0] != 0 or blok[1] != 2:
            return None
        scheid = blok.find(b"\0", 2)
        if scheid < 10:
            return None
        sessie = blok[scheid + 1:]
        return sessie if len(sessie) == 16 else None
    except (ValueError, TypeError):
        return None


# ---- Annex-B (annexb.ts) ----
def nal_starts(buf: bytes) -> list[int]:
    uit, i, n = [], 0, len(buf)
    while i + 3 <= n:
        j = buf.find(b"\0\0\x01", i)
        if j < 0:
            break
        uit.append(j + 3)
        i = j + 3
    return uit


def codec_van(buf: bytes) -> str | None:
    for p in nal_starts(buf[:200]):
        if p > 64 or p >= len(buf):
            break
        b = buf[p]
        if b & 0x80:  # forbidden bit: no NAL header
            continue
        if (b & 0x1F) in (7, 8):
            return "h264"
        # an HEVC parameter set has layer 0 and temporal id 1 in its second byte; an H.264 P-slice (0x41) never does
        if ((b >> 1) & 0x3F) in (32, 33, 34) and p + 1 < len(buf) and buf[p + 1] == 0x01:
            return "h265"
    return None


def heeft_idr(buf: bytes, codec: str) -> bool:
    for p in nal_starts(buf):
        if p >= len(buf):
            break
        b = buf[p]
        if codec == "h265":
            if ((b >> 1) & 0x3F) in (19, 20):
                return True
        elif (b & 0x1F) == 5:
            return True
    return False


def begint_eenheid(body: bytes) -> bool:
    return len(body) >= 4 and body[0] == 0 and body[1] == 0 and (body[2] == 1 or (body[2] == 0 and body[3] == 1))


@dataclass
class Beeld:
    """One whole access unit: Annex-B bytes with its codec and size."""

    keyframe: bool
    data: bytes
    breedte: int
    hoogte: int
    codec: str | None
    t: float = field(default_factory=time.monotonic)


class Samensteller:
    """Join the parts of one access unit (video.ts AccessUnitAssembler)."""

    def __init__(self) -> None:
        self._open: tuple[tuple[int, int], list[bytes], int, int, bool] | None = None
        self.verloren = 0

    def push(self, payload: bytes, body: bytes | None) -> list[Beeld]:
        if len(payload) < 22 or not body:
            self.weg()
            return []
        lengte, vlag = struct.unpack_from("<IB", payload, 0)
        volgnr = struct.unpack_from("<H", payload, 6)[0]
        br, ho = struct.unpack_from("<hh", payload, 0x0A)
        ts = struct.unpack_from("<I", payload, 0x0E)[0]
        vol = lengte == STUK
        o = self._open
        if o and o[0][0] == volgnr and ((ts - o[0][1]) & 0xFFFFFFFF) <= 100 and not begint_eenheid(body):
            o[1].append(body)
            if sum(len(x) for x in o[1]) > BEELD_MAX:
                self.weg()
                return []
            if vol:
                return []
            self._open = None
            return [self._eenheid(b"".join(o[1]), o[4], o[2], o[3])]
        self.weg()
        if not begint_eenheid(body):
            return []
        if vol:
            self._open = ((volgnr, ts), [body], br, ho, bool(vlag & 1))
            return []
        return [self._eenheid(body, bool(vlag & 1), br, ho)]

    @staticmethod
    def _eenheid(data: bytes, key: bool, br: int, ho: int) -> Beeld:
        codec = codec_van(data)
        return Beeld(key or (codec is not None and heeft_idr(data, codec)), data, br, ho, codec)

    def weg(self) -> None:
        if self._open is not None:
            self._open = None
            self.verloren += 1


def eigen_ip() -> str | None:
    """The address this host would use towards the internet (no packet leaves: a UDP connect only routes)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(2)
        s.connect(("8.8.8.8", 53))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, sessie: P2PSessie) -> None:
        self.sessie = sessie
        self.t: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.t = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        if sock is not None:
            with suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, ONTVANG_BUFFER)

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        try:
            self.sessie._ontvang(data, (addr[0], addr[1]), self)
        except Exception as err:  # noqa: BLE001 - one bad datagram never ends the session
            _LOGGER.debug("Thuiswatts Eufy P2P datagram: %s", type(err).__name__)

    def error_received(self, exc: Exception) -> None:
        _LOGGER.debug("Thuiswatts Eufy P2P socket: %s", type(exc).__name__)


Ciphers = Callable[[int], Awaitable[dict[str, str] | None]]


class P2PSessie:
    """One P2P session to one station. Use: await verbind(); await level2(); start_live(); read `beelden`; sluit()."""

    def __init__(self, serial: str, did: str, *, servers: list[str] | None = None, dsk: str | None = None,
                 lan: str | None = None, account: str = "", ciphers: Ciphers | None = None, broadcast: bool = True,
                 lookup_poort: int = LOOKUP_POORT, server_poort: int = SERVER_POORT) -> None:
        self.serial, self.did = serial, did
        self._did20 = did_bytes(did)
        self.level1 = level1_sleutel(serial, did)
        self._servers_namen = list(servers or [])
        self._servers: list[Adres] = []
        self._dsk = dsk
        self._lan = lan
        self.account = account
        self._ciphers = ciphers
        self._broadcast = broadcast
        self._lookup_poort, self._server_poort = lookup_poort, server_poort
        self._hoofd: _Proto | None = None
        self._probes: list[_Proto] = []
        self._eigen: str | None = None
        self.peer: Adres | None = None
        self.route: str | None = None  # lan, cloud, relais
        self._verbonden = asyncio.Event()
        self._gesloten = False
        self._seq = 0
        self._acked: int | None = None
        self._relais: dict[str, Any] | None = None
        self._pong: bytes | None = None
        self.laatst_gehoord = 0.0
        self._taken: list[asyncio.Task] = []
        # inbound
        self._laatste: dict[int, int] = {}
        self._wacht: dict[int, dict[int, bytes]] = {}
        self._wacht_sinds: dict[int, float] = {}
        self._half: dict[int, tuple[Kop | None, list[bytes], int]] = {}
        # level 2
        self._gw_klaar = asyncio.Event()
        self.level2_stand = "onbekend"  # ja, ecb, helder, geweigerd, geen-sleutel, mislukt, geen-antwoord
        self._l2: bytes | None = None
        self._l2_ecb: bytes | None = None
        self._l2_seq = 0
        self._cipher_id: int | None = None
        self._clear_nr = 0
        # media
        self._rsa: rsa.RSAPrivateKey | None = None
        self._rsa_hex: str | None = None
        self._onbevestigd: dict[int, tuple[bytes, float, float]] = {}
        self.start_bevestigd = asyncio.Event()
        self.antwoorden: list[tuple[int, int]] = []  # (command, int32 result) the station answered
        self.beelden: asyncio.Queue[Beeld] = asyncio.Queue(maxsize=240)
        self._samen = Samensteller()
        self.videoframes = 0
        self.onleesbaar = 0

    # ---- connect ----
    async def _socket(self) -> _Proto:
        loop = asyncio.get_running_loop()
        _, proto = await loop.create_datagram_endpoint(lambda: _Proto(self), local_addr=("0.0.0.0", 0), allow_broadcast=True)
        return proto  # type: ignore[return-value]

    async def verbind(self, max_s: float = VERBIND_MAX) -> str:
        """Find the station and open the path. Returns the route (lan, cloud or relais); raises P2PFout("geen-verbinding")."""
        loop = asyncio.get_running_loop()
        self._hoofd = await self._socket()
        cloud = bool(self._dsk and self._servers_namen)
        if cloud:
            for naam in self._servers_namen:
                try:
                    if ipaddress.ip_address(naam).version == 4:
                        self._servers.append((naam, self._server_poort))
                        continue
                except ValueError:
                    pass
                with suppress(OSError):
                    for info in await loop.getaddrinfo(naam, self._server_poort, family=socket.AF_INET, type=socket.SOCK_DGRAM):
                        a = (info[4][0], self._server_poort)
                        if a not in self._servers:
                            self._servers.append(a)
            self._eigen = await loop.run_in_executor(None, eigen_ip)
            self._probes = [await self._socket() for _ in range(PROBES)]
        tot = time.monotonic() + max_s
        while not self._verbonden.is_set() and not self._gesloten:
            self._stuur_lookups()
            with suppress(TimeoutError):
                async with asyncio.timeout(LOOKUP_ELKE):
                    await self._verbonden.wait()
            if time.monotonic() > tot:
                await self.sluit()
                raise P2PFout("geen-verbinding")
        if self._gesloten or self.peer is None:
            raise P2PFout("gesloten")
        return self.route or "lan"

    def _stuur_lookups(self) -> None:
        assert self._hoofd is not None
        if self._broadcast:
            self._stuur(("255.255.255.255", self._lookup_poort), LOCAL_LOOKUP, b"\0\0")
        if self._lan:
            self._stuur((self._lan, self._lookup_poort), LOCAL_LOOKUP, b"\0\0")
        if self._dsk and self._servers:
            for p in [self._hoofd, *self._probes]:
                eigen_poort = p.t.get_extra_info("sockname")[1] if p.t else 0
                if self._eigen:
                    inhoud = self._did20 + _adres_bytes(self._eigen, eigen_poort) + b"\x02\x05\x01\x05" + self._dsk.encode() + b"\0\0\0\0"
                    soort = LOOKUP_WITH_KEY
                else:
                    inhoud, soort = self._did20 + self._dsk.encode() + b"\0\0\0\0", LOOKUP_WITH_KEY2
                for a in self._servers:
                    self._stuur(a, soort, inhoud, p)
            if self._acked is not None and self._relais is None:
                self._acked += 1
                if self._acked > RELAIS_NA:
                    self._relais = {"stap": "lijst", "relais": []}
            self._stuur_relais()

    def _stuur_relais(self) -> None:
        r = self._relais
        if not r or self._verbonden.is_set():
            return
        if r["stap"] == "lijst":
            for a in self._servers:
                self._stuur(a, LOOKUP_WITH_KEY2, self._did20 + (self._dsk or "").encode() + b"\0\0\0\0")
        elif r["stap"] == "hallo":
            for a in r["relais"]:
                self._stuur(a, RLY_HELLO)
        elif r["stap"] == "poort" and r.get("via"):
            self._stuur(r["via"], RLY_PORT)
        elif r["stap"] == "vraag" and r.get("via") and r.get("merk") is not None:
            inhoud = self._did20 + _adres_bytes(*r["via"]) + struct.pack(">I", r["merk"] & 0xFFFFFFFF)
            for a in self._servers:
                self._stuur(a, RLY_REQ, inhoud)

    def _relais_antwoord(self, msg: bytes, van: Adres) -> None:
        r = self._relais
        if not r or self._verbonden.is_set():
            return
        k = msg[:2]
        if k == LIST_REQ_ACK and r["stap"] in ("lijst", "hallo"):
            n = msg[4] if len(msg) > 4 else 0
            for i in range(n):
                if 8 + 16 * (i + 1) > len(msg):
                    break
                a = _lees_adres(msg, 8 + 16 * i)
                if a[0] != "0.0.0.0" and a not in r["relais"]:
                    r["relais"].append(a)
            if r["relais"]:
                r["stap"] = "hallo"
        elif k == RLY_HELLO_ACK and r["stap"] == "hallo" and van in r["relais"]:
            r["via"], r["stap"] = van, "poort"
        elif k == RLY_PORT_ACK and r["stap"] == "poort" and r.get("via") and len(msg) >= 10:
            r["merk"] = struct.unpack_from(">I", msg, 4)[0]
            r["via"] = (r["via"][0], struct.unpack_from(">H", msg, 8)[0])
            r["stap"] = "vraag"
        else:
            return
        self._stuur_relais()

    def _check_cam(self, a: Adres, proto: _Proto) -> None:
        inhoud = self._did20 + b"\0\0\0"
        self._stuur(a, CHECK_CAM, inhoud, proto)
        for p in range(a[1] - 3, a[1] + 4):
            if p != a[1] and 0 < p < 65536:
                self._stuur((a[0], p), CHECK_CAM, inhoud, proto)

    def _ontvang(self, msg: bytes, van: Adres, proto: _Proto) -> None:
        if len(msg) < 2 or self._gesloten:
            return
        k = msg[:2]
        van_peer = self._verbonden.is_set() and van == self.peer
        if van_peer:
            self.laatst_gehoord = time.monotonic()
        if k == DATA:
            if van_peer:
                self._data(msg, van)
            return
        if k == ACK:
            if van_peer:
                self._ack(msg)
            return
        if k == PING:
            self._stuur(van, PONG, b"", proto)
            return
        if k == PONG:
            self._pong = msg[4:] if len(msg) > 4 else None
            return
        if k == END:
            if van_peer:
                asyncio.get_running_loop().create_task(self.sluit(stuur_end=False))
            return
        if self._verbonden.is_set():
            return
        if k == LOCAL_LOOKUP_RESP:  # same two bytes as CHECK_CAM: from a station it is its answer to our lookup
            self._check_cam(van, proto)
        elif k == LOOKUP_ADDR and len(msg) >= 12:
            a = _lees_adres(msg, 4)
            if a[0] != "0.0.0.0":
                self._check_cam(a, proto)
        elif k == RLY_TO and len(msg) >= 24:
            a, handvat = _lees_adres(msg, 4), struct.unpack_from(">I", msg, 20)[0]
            if a[0] != "0.0.0.0":
                for _ in range(RELAIS_KOPIEEN):
                    self._stuur(a, RLY_PKT, struct.pack(">I", handvat) + self._did20 + b"\0\0\0\0", proto)
        elif k == RLY_RDY:
            if msg[4:24] == self._did20:
                self._verbonden_met(van, proto, "relais")
        elif k == P2P_REQ_ACK:
            if self._acked is None and len(msg) > 4 and msg[4] == 0:
                self._acked = 0
        elif k in (LIST_REQ_ACK, RLY_HELLO_ACK, RLY_PORT_ACK, RLY_REQ_ACK):
            if proto is self._hoofd:
                self._relais_antwoord(msg, van)
        elif k == CAM_ID:
            lan = self._lan == van[0] or (prive_ip(van[0]) is not None)
            self._verbonden_met(van, proto, "lan" if lan else "cloud")

    def _verbonden_met(self, a: Adres, proto: _Proto, route: str) -> None:
        if self._verbonden.is_set():
            return
        for p in [self._hoofd, *self._probes]:
            if p is not None and p is not proto and p.t is not None:
                p.t.close()
        self._hoofd, self._probes = proto, []
        self.peer, self.route = a, route
        self._relais = None
        self.laatst_gehoord = time.monotonic()
        self._verbonden.set()
        self._stuur_commando(CMD_GATEWAYINFO, leeg_lijf(STATION_KANAAL))
        self._stuur(a, PING, self._pong or b"")
        self._taken.append(asyncio.get_running_loop().create_task(self._hartslag()))

    async def _hartslag(self) -> None:
        while not self._gesloten and self.peer:
            await asyncio.sleep(HARTSLAG)
            self._stuur(self.peer, PING, self._pong or b"")
            if time.monotonic() - self.laatst_gehoord > HARTSLAG * 4:
                await self.sluit(stuur_end=False)
                return

    # ---- send ----
    def _stuur(self, a: Adres, soort: bytes, inhoud: bytes = b"", proto: _Proto | None = None) -> None:
        p = proto or self._hoofd
        if p is None or p.t is None or p.t.is_closing() or not 0 < a[1] < 65536:
            return
        with suppress(OSError):
            p.t.sendto(bericht(soort, inhoud), a)

    def _stuur_commando(self, cmd: int, lijf: bytes) -> int:
        """The one gate for DATA commands: only what TOEGESTAAN lists leaves this module."""
        if cmd not in TOEGESTAAN:
            raise P2PFout("commando-niet-toegestaan")
        if self.peer is None:
            raise P2PFout("niet-verbonden")
        seq = self._seq
        self._seq = (self._seq + 1) & 0xFFFF
        self._stuur(self.peer, DATA, commando_kop(seq, cmd) + lijf)
        return seq

    # ---- receive ----
    def _data(self, msg: bytes, van: Adres) -> None:
        if len(msg) < 8:
            return
        soort = msg[5]
        seq = struct.unpack_from(">H", msg, 6)[0]
        self._stuur(van, ACK, bytes([0xD1, soort if soort in (0, 1, 2, 3) else 0]) + struct.pack(">HH", 1, seq))
        vorig = self._laatste.get(soort)
        stap = 1 if vorig is None else (seq - vorig) & 0xFFFF
        if stap == 0:
            return
        if stap > TERUG:
            if 0x10000 - stap <= OUD:
                return
            self._wacht.pop(soort, None)
            self._half.pop(soort, None)
            self._laatste[soort] = seq
            self._samen.weg()
            self._zet_samen(soort, msg[8:])
            return
        if stap == 1:
            self._laatste[soort] = seq
            self._zet_samen(soort, msg[8:])
            self._leeg_wacht(soort)
            return
        w = self._wacht.setdefault(soort, {})
        w.setdefault(seq, msg[8:])
        self._wacht_sinds.setdefault(soort, time.monotonic())
        if len(w) > GAT_MAX or time.monotonic() - self._wacht_sinds[soort] > GAT_WACHT.get(soort, GAT_WACHT_ANDERS):
            self._sla_gat_over(soort)

    def _leeg_wacht(self, soort: int) -> None:
        w = self._wacht.get(soort)
        while w:
            volgende = (self._laatste[soort] + 1) & 0xFFFF
            if volgende not in w:
                break
            self._laatste[soort] = volgende
            self._zet_samen(soort, w.pop(volgende))
        if not w:
            self._wacht.pop(soort, None)
            self._wacht_sinds.pop(soort, None)

    def _sla_gat_over(self, soort: int) -> None:
        w = self._wacht.get(soort) or {}
        if not w:
            return
        laatste = self._laatste[soort]
        vroegste = min(w, key=lambda s: (s - laatste) & 0xFFFF)
        self._half.pop(soort, None)
        if soort == T_VIDEO:
            self._samen.weg()
        self._laatste[soort] = (vroegste - 1) & 0xFFFF
        self._wacht_sinds[soort] = time.monotonic()
        self._leeg_wacht(soort)

    def _zet_samen(self, soort: int, lijf: bytes) -> None:
        half = self._half.pop(soort, None)
        if half and half[0] is None:
            lijf = b"".join(half[1]) + lijf
        elif half:
            kop, stukken, n = half
            neem = min(kop.lengte - n, len(lijf))
            stukken.append(lijf[:neem])
            n += neem
            lijf = lijf[neem:]
            if n < kop.lengte:
                self._half[soort] = (kop, stukken, n)
                return
            self._frame(kop, b"".join(stukken), soort)
        while len(lijf) >= HEADER and lijf[:4] == MAGIC:
            kop = lees_kop(lijf)
            inhoud = lijf[HEADER:]
            if kop.lengte > BEELD_MAX:
                return
            if len(inhoud) < kop.lengte:
                self._half[soort] = (kop, [inhoud], len(inhoud))
                return
            self._frame(kop, inhoud[:kop.lengte], soort)
            lijf = lijf[HEADER + kop.lengte:]
        if 0 < len(lijf) < HEADER and MAGIC.startswith(lijf[:4]):
            self._half[soort] = (None, [lijf], len(lijf))

    def _frame(self, kop: Kop, inhoud: bytes, soort: int) -> None:
        if kop.cmd == CMD_VIDEO_FRAME:
            self._video(kop, inhoud)
            return
        if kop.cmd == CMD_AUDIO_FRAME:
            return  # no sound: show only
        data = inhoud
        if kop.sign in (2, 8) and self._l2:
            if (d := self._open_l2(inhoud, kop.sign)) is not None:
                data = d
        elif kop.sign > 0 and data and len(data) % 16 == 0:
            with suppress(ValueError):
                data = ecb(self.level1, data, uit=True)
        if kop.cmd == CMD_GATEWAYINFO and kop.sign <= 1 and self.level2_stand == "onbekend":
            self.level2_stand = "bezig"
            asyncio.get_running_loop().create_task(self._onderhandel(data, kop.versie))
        if (kop.cmd == CMD_GET_DEVICE_PING and soort == T_CONTROL and kop.kanaal == 0 and inhoud == b"\0" * 8
                and self.account):
            with suppress(P2PFout):
                self._stuur_commando(CMD_GET_DEVICE_PING, int_tekst_lijf(0, 0, self.account, kop.kanaal))
        if kop.cmd in (CMD_SET_PAYLOAD, CMD_CONTROL_PAYLOAD, CMD_START_REALTIME_MEDIA, CMD_STOP_REALTIME_MEDIA) and (
                len(data) == 4 or (kop.sign == 0 and len(data) == 132)) and not data.lstrip(b"\0").startswith(b"{"):
            self.antwoorden.append((kop.cmd, struct.unpack_from("<i", data, 0)[0]))
            del self.antwoorden[:-10]

    async def _onderhandel(self, gw: bytes, versie: int) -> None:
        try:
            if len(gw) >= 4 and struct.unpack_from("<i", gw, 0)[0] == GATEWAY_GEWEIGERD:
                self.level2_stand = "geweigerd"
                return
            self._cipher_id = struct.unpack_from("<H", gw, 0)[0] if len(gw) >= 2 else 0
            if self._cipher_id == 0:
                self.level2_stand = "helder"
                return
            sleutels = await self._ciphers(self._cipher_id) if self._ciphers else None
            ecc_hex = (sleutels or {}).get("ecc") if versie == 8 else None
            rsa_k = (sleutels or {}).get("rsa") if versie != 8 else None
            if not ecc_hex and not rsa_k:
                self.level2_stand = "geen-sleutel"
                return
            if ecc_hex:
                self._l2 = level2_ecc(gw, ecc_hex)
                self.level2_stand = "ja" if self._l2 else "mislukt"
            else:
                self._l2_ecb = level2_rsa(gw, rsa_k)  # type: ignore[arg-type]
                self.level2_stand = "ecb" if self._l2_ecb else "mislukt"
        except Exception as err:  # noqa: BLE001 - level 2 is optional; level 1 remains
            _LOGGER.debug("Thuiswatts Eufy P2P level 2: %s", type(err).__name__)
            self.level2_stand = "mislukt"
        finally:
            self._gw_klaar.set()

    async def level2(self, max_s: float = 4.0) -> str:
        """Wait for the gateway answer and its key (the station sends it right after connect)."""
        with suppress(TimeoutError):
            async with asyncio.timeout(max_s):
                await self._gw_klaar.wait()
        if self.level2_stand in ("onbekend", "bezig"):
            self.level2_stand = "geen-antwoord" if self.level2_stand == "onbekend" else "bezig"
        return self.level2_stand

    def _open_l2(self, p: bytes, sign: int) -> bytes | None:
        off = 32 if sign == 8 else 28
        if not self._l2 or len(p) < off:
            return None
        try:
            return AESGCM(self._l2).decrypt(p[16:28], p[off:] + p[:16], GCM_AAD)
        except Exception:  # noqa: BLE001 - not ours
            return None

    def _sluit_l2(self, plat: bytes) -> bytes:
        assert self._l2 is not None
        nonce = os.urandom(12)
        ct = AESGCM(self._l2).encrypt(nonce, plat, GCM_AAD)
        sub = struct.pack("<I", (LEVEL2_SEQ_BASE + self._l2_seq) & 0xFFFFFFFF)
        self._l2_seq += 1
        return ct[-16:] + nonce + sub + ct[:-16]

    def _ack(self, msg: bytes) -> None:
        if len(msg) < 8 or msg[4] != 0xD1 or msg[5] != T_DATA:
            return
        n = struct.unpack_from(">H", msg, 6)[0]
        for i in range(n):
            if 8 + 2 * i + 2 > len(msg):
                break
            if self._onbevestigd.pop(struct.unpack_from(">H", msg, 8 + 2 * i)[0], None) is not None:
                self.start_bevestigd.set()

    # ---- media ----
    def rsa_modulus(self) -> str:
        if self._rsa_hex is None:
            self._rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
            self._rsa_hex = format(self._rsa.public_key().public_numbers().n, "x").rjust(256, "0")
        return self._rsa_hex

    def _start_json(self, kanaal: int, helder_nr: int | None = None) -> bytes:
        if helder_nr is not None:
            return json.dumps({"commandType": CMD_START_LIVE, "data": {"accountId": self.account, "encryptkey": self.rsa_modulus(),
                                                                       "msg_id": helder_nr, "streamtype": 1}}, separators=(",", ":")).encode()
        nu = int(time.time() * 1000)
        return json.dumps({"commandType": CMD_START_LIVE, "data": {
            "cmd": CMD_START_LIVE, "account_id": self.account, "accountId": self.account, "mValueStrSub": self.account,
            "mChannel": kanaal, "mValue3": 0, "mValue5": 0, "msg_id": 1, "camera_type": 0, "entrytype": 0,
            "extValue": CMD_START_LIVE, "ivalue": 1, "restore": 0, "streamtype": 2, "video_type": 12, "timestamp": nu,
            "transaction": str(nu), "encryptkey": self.rsa_modulus()}}, separators=(",", ":")).encode()

    def manier(self) -> str:
        """How a start goes on this station: l2, helder, set-payload (level 2 refused) or l1."""
        if self._l2:
            return "l2"
        if self._cipher_id == 0:
            return "helder"
        if self.level2_stand == "geweigerd" and not self._l2_ecb:
            return "set-payload"
        return "l1"

    def start_live(self, kanaal: int = 0, *, gekoppeld: bool = False) -> str:
        """Ask the station for its realtime picture of `kanaal`. Returns the way it was asked. Raises P2PFout when the
        station needs a level-2 key we do not have (a camera behind a base)."""
        if gekoppeld:
            if not self._l2:
                raise P2PFout("geen-level2")
            self._media_l2(CMD_START_REALTIME_MEDIA, kanaal)
            return "basis-l2"
        m = self.manier()
        cmd = CMD_CONTROL_PAYLOAD
        if m == "l2":
            lijf = ruw_lijf(self._sluit_l2(self._start_json(kanaal)), kanaal, 8, (8, 0), START_TYPE_L2)
        elif m == "helder":
            self._clear_nr = self._clear_nr % 0xFF + 1
            lijf = ruw_lijf(self._start_json(kanaal, self._clear_nr), kanaal, 0, (1, self._clear_nr), 0)
        elif m == "set-payload":
            body = json.dumps({"cmd": CMD_START_REALTIME_MEDIA, "payload": {"ClientOS": "IOS", "key": self.rsa_modulus(), "entrytype": 0,
                               "timestamp": int(time.time() * 1000), "msg_id": 2, "streamtype": 2}, "account_id": self.account},
                              separators=(",", ":")).encode()
            cmd, lijf = CMD_SET_PAYLOAD, ruw_lijf(body, kanaal, 0, (1, 0), START_TYPE_L1)
        else:
            lijf = ruw_lijf(ecb(self.level1, nul_pad(self._start_json(kanaal))), kanaal, 1, (1, 0), START_TYPE_L1)
        seq = self._stuur_commando(cmd, lijf)
        nu = time.monotonic()
        self._onbevestigd = {seq: (commando_kop(seq, cmd) + lijf, nu, nu)}
        self.start_bevestigd.clear()
        self._taken.append(asyncio.get_running_loop().create_task(self._herhaal_start()))
        return m

    async def _herhaal_start(self) -> None:
        while self._onbevestigd and not self._gesloten:
            await asyncio.sleep(START_HERHAAL)
            for seq, (pakket, eerst, _) in list(self._onbevestigd.items()):
                if time.monotonic() - eerst > START_MAX:
                    self._onbevestigd.pop(seq, None)
                elif self.peer:
                    self._stuur(self.peer, DATA, pakket)

    def houd_live(self, kanaal: int = 0, *, gekoppeld: bool = False) -> None:
        """Keep a running picture going (every HOUD_ELKE seconds while someone watches)."""
        if gekoppeld:
            if self._l2:
                self._media_l2(CMD_START_REALTIME_MEDIA, kanaal)
            return
        self._stuur_commando(CMD_STREAM_KEEPALIVE, leeg_lijf(kanaal))

    def stop_live(self, kanaal: int = 0, *, gekoppeld: bool = False) -> None:
        if self.peer is None or self._gesloten:
            return
        body = struct.pack("<I", kanaal & 0xFFFFFFFF)
        with suppress(P2PFout):
            if gekoppeld:
                if self._l2:
                    self._media_l2(CMD_STOP_REALTIME_MEDIA, kanaal)
            elif self._l2:
                self._stuur_commando(CMD_STOP_REALTIME_MEDIA, ruw_lijf(self._sluit_l2(body), kanaal, 8, (8, 0), 0))
            elif self.manier() in ("helder", "set-payload"):
                if self.manier() == "helder":
                    self._clear_nr = self._clear_nr % 0xFF + 1
                magic = (1, self._clear_nr) if self.manier() == "helder" else (1, 0)
                self._stuur_commando(CMD_STOP_REALTIME_MEDIA, ruw_lijf(body, kanaal, 0, magic, 0))
            else:
                self._stuur_commando(CMD_STOP_REALTIME_MEDIA, leeg_lijf(kanaal))

    def _media_l2(self, sub: int, kanaal: int) -> None:
        if sub not in MEDIA_SUB or not self._l2:
            raise P2PFout("commando-niet-toegestaan")
        inner: dict[str, Any] = {"ClientOS": "Android", "accountId": self.account, "camera_type": 0, "entrytype": 0,
                                 "key": self.rsa_modulus(), "streamtype": 2} if sub == CMD_START_REALTIME_MEDIA else {}
        waarde = json.dumps({"account_id": self.account, "cmd": sub, "mChannel": kanaal, "mValue3": sub, "payload": inner},
                            separators=(",", ":")).encode()
        stroom = 0 if kanaal in (STATION_KANAAL, 0) else 0x0A + (self._l2_seq & 0x7F)
        self._stuur_commando(CMD_SET_PAYLOAD, ruw_lijf(self._sluit_l2(waarde), kanaal, 8, (8, 0), stroom))

    def _video(self, kop: Kop, payload: bytes) -> None:
        self.videoframes += 1
        body = self._ontsleutel_video(payload, kop.sign)
        if body is None:
            self.onleesbaar += 1
        for b in self._samen.push(payload, body):
            if self.beelden.full():
                with suppress(asyncio.QueueEmpty):
                    self.beelden.get_nowait()
            self.beelden.put_nowait(b)

    def _ontsleutel_video(self, data: bytes, sign: int) -> bytes | None:
        """p2p-session.ts decodeVideoFrame: an AES key sealed for our RSA key opens the first 128 bytes, the rest is
        clear; without a seal the frame is clear (a camera behind a base)."""
        if len(data) < 22:
            return None
        lengte = struct.unpack_from("<I", data, 0)[0]
        begin = 22
        sleutel = None
        if sign > 0 and lengte >= 128:
            if self._rsa is None or len(data) < 150:
                return None
            try:
                sleutel = self._rsa.decrypt(data[22:150], asym_padding.PKCS1v15())
            except ValueError:
                return None
            begin = 151
        if sleutel and len(sleutel) >= 16:
            k = sleutel[:32] if len(sleutel) >= 32 else sleutel[:16]
            try:
                kop = ecb(k, data[begin:begin + 128], uit=True)
            except ValueError:
                return None
            return kop + data[begin + 128:begin + lengte]
        body = data[begin:begin + lengte]
        return body or None

    async def sluit(self, *, stuur_end: bool = True) -> None:
        if self._gesloten:
            return
        if stuur_end and self.peer:
            self._stuur(self.peer, END)
        self._gesloten = True
        for t in self._taken:
            if t is not asyncio.current_task():
                t.cancel()
        for p in [self._hoofd, *self._probes]:
            if p is not None and p.t is not None:
                p.t.close()
        self._probes = []
        self._verbonden.set()  # wake a waiting verbind()

    @property
    def gesloten(self) -> bool:
        return self._gesloten
