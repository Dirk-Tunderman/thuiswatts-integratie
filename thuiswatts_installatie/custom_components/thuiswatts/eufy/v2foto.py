"""The v2 picture of an Eufy push ("v2_eufysecurity:"), opened without a key (DIR-2223, Dirk/Smart Home 21-12).

Our own code, written from reading the example mega-yfue/eufy-sdk (src/transport/http/decodeImageV2.ts and
jpeg-scan.ts, commit 0e43175, read only): v2 is not encryption of the whole picture but of its head. The head of a
baseline JPEG (quantization tables, size, luma Huffman tables) is scrambled; from the standard DC-chroma Huffman table
(FF C4 00 1F 01) on, or from a DRI segment just before the scan, the rest is the camera's plain JPEG. So we build a
standard head in front of that tail. Three things the scrambled head held are read back from the scan itself:
- the chroma subsampling: only the right one walks the Huffman-coded scan to its last byte on a whole MCU;
- the frame size: a factor pair of that MCU count, chosen by how alike each row of blocks is to the one above;
- the quality: one probe decode (Pillow, which Home Assistant ships) measures how far the picture falls short of the
  full 0..255 range, and the head gets quantization tables scaled by that much. The scan itself is never re-encoded.
Returns a JPEG, or None with a reason (for the house's logbook). Never a key; nothing leaves the house but the JPEG.
"""

from __future__ import annotations

from io import BytesIO

V2_PREFIX = b"v2_eufysecurity:"
DRI_SEGMENT = bytes([0xFF, 0xDD, 0x00, 0x04])
SOS_HEADER = bytes([0xFF, 0xDA, 0x00, 0x0C, 0x03])

ZIGZAG = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
          35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47,
          55, 62, 63]
# the standard tables of ITU T.81 Annex K (quality 50, natural order)
QUANT_LUMA = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
              14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
              49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99]
QUANT_CHROMA = [17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
                47, 66, 99, 99, 99, 99, 99, 99] + [99] * 32
DHT_DC_LUMA = bytes.fromhex("ffc4001f0000010501010101010100000000000000000102030405060708090a0b")
DHT_AC_LUMA = bytes.fromhex(
    "ffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c1"
    "1552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768"
    "696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7"
    "c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa")
DHT_DC_CHROMA = bytes.fromhex("ffc4001f0100030101010101010101010000000000000102030405060708090a0b")
DHT_AC_CHROMA = bytes.fromhex(
    "ffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c1"
    "09233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465"
    "666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2"
    "c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9fa")
DC_CHROMA = DHT_DC_CHROMA[:5]
SOI = b"\xff\xd8"
APP0 = bytes.fromhex("ffe000104a46494600010100000100010000")
MCU = {0: (8, 8), 1: (16, 8), 2: (16, 16)}  # 4:4:4, 4:2:2, 4:2:0
LUMA_SAMPLING = {0: (1, 1), 1: (2, 1), 2: (2, 2)}
REFERENCE_QUALITY = 85
MAX_STRETCH = 8.0
MAX_EDGE = 4096
MIN_ASPECT, MAX_ASPECT = 0.4, 4.0
MAX_BLOB = 2_000_000


def is_v2(data: bytes) -> bool:
    return data[: len(V2_PREFIX)] == V2_PREFIX


def _scale(base: list[int], quality: int) -> list[int]:
    factor = 5000 // quality if quality < 50 else 200 - quality * 2
    return [min(255, max(1, (v * factor + 50) // 100)) for v in base]


def _dqt(table: list[int], tid: int, quality: int) -> bytes:
    q = _scale(table, quality)
    return bytes([0xFF, 0xDB, 0x00, 0x43, tid]) + bytes(q[ZIGZAG[i]] for i in range(64))


def _sof(width: int, height: int, sub: int) -> bytes:
    f = 0x22 if sub == 2 else 0x21 if sub == 1 else 0x11
    return bytes([0xFF, 0xC0, 0x00, 0x11, 0x08, height >> 8, height & 0xFF, width >> 8, width & 0xFF,
                  0x03, 0x01, f, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01])


def kop(width: int, height: int, sub: int, quality: int) -> bytes:
    return SOI + APP0 + _dqt(QUANT_LUMA, 0, quality) + _dqt(QUANT_CHROMA, 1, quality) + _sof(width, height, sub) + DHT_DC_LUMA + DHT_AC_LUMA


# ---- a Huffman walk of the scan that decodes no pixels (spec F.2.2.3, F.16) ----
class _Einde(Exception):
    pass


def _tabellen(segment: bytes, into: dict[int, tuple[list[int], list[int], list[int], bytes]]) -> None:
    end = 2 + ((segment[2] << 8) | segment[3])
    at = 4
    while at < end and at + 17 <= len(segment):
        tid = segment[at]
        counts = segment[at + 1: at + 17]
        total = sum(counts)
        values = segment[at + 17: at + 17 + total]
        mincode, maxcode, valptr = [0] * 17, [-1] * 17, [0] * 17
        code = index = 0
        for length in range(1, 17):
            n = counts[length - 1]
            if n:
                valptr[length], mincode[length] = index, code
                code += n
                index += n
                maxcode[length] = code - 1
            code <<= 1
        into[tid] = (mincode, maxcode, valptr, values)
        at += 17 + total


class _Bits:
    def __init__(self, data: bytes, start: int) -> None:
        self.data, self.pos, self.bits, self.n, self.herstart = data, start, 0, 0, False

    def bit(self) -> int:
        if self.n == 0:
            if self.pos >= len(self.data):
                raise _Einde
            b = self.data[self.pos]
            self.pos += 1
            if b == 0xFF:
                nxt = self.data[self.pos] if self.pos < len(self.data) else None
                if nxt == 0x00:
                    self.pos += 1
                elif nxt is not None and 0xD0 <= nxt <= 0xD7:
                    self.pos += 1
                    self.herstart = True
                    if self.pos >= len(self.data):
                        raise _Einde
                    b = self.data[self.pos]
                    self.pos += 1
                    if b == 0xFF:
                        raise _Einde
                else:
                    self.pos -= 1
                    raise _Einde
            self.bits, self.n = b, 8
        self.n -= 1
        return (self.bits >> self.n) & 1

    def lees(self, length: int) -> int:
        v = 0
        for _ in range(length):
            v = (v << 1) | self.bit()
        return v


def _huff(r: _Bits, t: tuple[list[int], list[int], list[int], bytes]) -> int:
    mincode, maxcode, valptr, values = t
    code = r.bit()
    for length in range(1, 17):
        if maxcode[length] >= 0 and code <= maxcode[length]:
            i = valptr[length] + code - mincode[length]
            if i >= len(values):
                raise _Einde
            return values[i]
        code = (code << 1) | r.bit()
    raise _Einde


def _blok(r: _Bits, comp: dict) -> int:
    n = _huff(r, comp["dc"])
    if n > 16:
        raise _Einde
    if n:
        v = r.lees(n)
        comp["pred"] += v - (1 << n) + 1 if v < (1 << (n - 1)) else v
    k = 1
    while k < 64:
        rs = _huff(r, comp["ac"])
        size, run = rs & 15, rs >> 4
        if size == 0:
            if run != 15:
                break
            k += 16
        else:
            k += run
            if k > 63:
                raise _Einde
            r.lees(size)
            k += 1
    return comp["pred"]


def scan(tail: bytes, sub: int) -> tuple[int, list[int], bool] | None:
    """(MCU count, luma DC per MCU, complete) under one subsampling; None when the tail is no baseline scan."""
    tabellen: dict[int, tuple[list[int], list[int], list[int], bytes]] = {}
    _tabellen(DHT_DC_LUMA, tabellen)
    _tabellen(DHT_AC_LUMA, tabellen)
    at, interval, start, toewijzing = 0, 0, -1, []
    while at + 3 < len(tail):
        if tail[at] != 0xFF:
            return None
        marker, length = tail[at + 1], (tail[at + 2] << 8) | tail[at + 3]
        if marker == 0xC4:
            _tabellen(tail[at: at + 2 + length], tabellen)
        elif marker == 0xDD and at + 5 < len(tail):
            interval = (tail[at + 4] << 8) | tail[at + 5]
        elif marker == 0xDA:
            n = tail[at + 4]
            toewijzing = [(tail[at + 6 + i * 2] >> 4, tail[at + 6 + i * 2] & 15) for i in range(n) if at + 6 + i * 2 < len(tail)]
            start = at + 2 + length
            break
        at += 2 + length
    if start < 0 or len(toewijzing) != 3:
        return None
    lh, lv = LUMA_SAMPLING[sub]
    comps = []
    for i, (dc, ac) in enumerate(toewijzing):
        if dc not in tabellen or (0x10 | ac) not in tabellen:
            return None
        comps.append({"h": lh if i == 0 else 1, "v": lv if i == 0 else 1, "dc": tabellen[dc], "ac": tabellen[0x10 | ac], "pred": 0})
    r = _Bits(tail, start)
    luma: list[int] = []
    gelezen = r.pos
    compleet = False
    try:
        while True:
            if interval and luma and len(luma) % interval == 0:
                r.n = 0
                for c in comps:
                    c["pred"] = 0
            if r.herstart:
                r.herstart = False
                for c in comps:
                    c["pred"] = 0
            som = 0
            for c in comps:
                for _ in range(c["h"] * c["v"]):
                    dc = _blok(r, c)
                    if c is comps[0]:
                        som += dc
            luma.append(round(som / (lh * lv)))
            gelezen = r.pos
            if gelezen >= len(tail):
                compleet = True
                break
    except _Einde:
        compleet = len(tail) - gelezen <= 2
    return len(luma), luma, compleet


def _schuif(luma: list[int], w: int, h: int) -> float:
    if h < 2:
        return float("inf")
    som = 0
    for y in range(1, h):
        a, b = y * w, (y - 1) * w
        for x in range(w):
            som += abs(luma[a + x] - luma[b + x])
    return som / (w * (h - 1))


def maat(tail: bytes) -> tuple[int, int, int] | None:
    """(subsampling, width, height) that explains the scan best, or None."""
    beste: tuple[float, int, int, int] | None = None
    for sub in (0, 1, 2):
        s = scan(tail, sub)
        if not s or not s[2] or s[0] < 1:
            continue
        mcus, luma, _ = s
        pw, ph = MCU[sub]
        for mw in range(1, mcus + 1):
            if mcus % mw:
                continue
            mh = mcus // mw
            w, h = mw * pw, mh * ph
            if w > MAX_EDGE or h > MAX_EDGE or not MIN_ASPECT <= w / h <= MAX_ASPECT:
                continue
            sh = _schuif(luma, mw, mh)
            if beste is None or sh < beste[0]:
                beste = (sh, sub, w, h)
    return (beste[1], beste[2], beste[3]) if beste else None


def staart(data: bytes) -> bytes | None:
    """The camera's plain tail, from its chroma Huffman tables on (put back when the cut is at the DRI)."""
    cut = data.find(DC_CHROMA)
    if cut >= 0:
        return data[cut:]
    sos = data.rfind(SOS_HEADER)
    dri = sos - len(DRI_SEGMENT) - 2
    if sos >= 0 and dri >= 0 and data[dri: dri + len(DRI_SEGMENT)] == DRI_SEGMENT:
        return DHT_DC_CHROMA + DHT_AC_CHROMA + data[dri:]
    return None


def _rek(img) -> float:
    """How much the picture falls short of the full range (0.5 % cut off each end per channel), at most MAX_STRETCH."""
    rek = float("inf")
    hist = img.convert("RGB").histogram()
    totaal = img.width * img.height
    cut = int(totaal * 0.5 / 100)
    for ch in range(3):
        h = hist[ch * 256:(ch + 1) * 256]
        lo, rest = 0, cut
        while lo < 255 and rest > 0 and rest >= h[lo]:
            rest -= h[lo]
            lo += 1
        hi, rest = 255, cut
        while hi > 0 and rest > 0 and rest >= h[hi]:
            rest -= h[hi]
            hi -= 1
        if hi <= lo:
            continue
        if lo < 128:
            rek = min(rek, 128 / (128 - lo))
        if hi > 128:
            rek = min(rek, 127 / (hi - 128))
    return 1.0 if rek == float("inf") else min(MAX_STRETCH, max(1.0, rek))


def _kwaliteit(rek: float) -> int:
    ref = 5000 // REFERENCE_QUALITY if REFERENCE_QUALITY < 50 else 200 - REFERENCE_QUALITY * 2
    f = ref * rek
    q = (200 - f) / 2 if f <= 100 else 5000 / f
    return min(99, max(1, round(q)))


def open_v2(data: bytes) -> tuple[bytes | None, str]:
    """(JPEG, "v2") or (None, reason): geen-staart, geen-maat, geen-pillow, onleesbaar, te-groot."""
    if not is_v2(data):
        return None, "geen-v2"
    if len(data) > MAX_BLOB:
        return None, "te-groot"
    t = staart(data)
    if t is None:
        return None, "geen-staart"
    m = maat(t)
    if m is None:
        return None, "geen-maat"
    sub, w, h = m
    try:
        from PIL import Image  # noqa: PLC0415 - Home Assistant ships Pillow; only needed for a v2 picture
    except ImportError:
        return None, "geen-pillow"
    ref = kop(w, h, sub, REFERENCE_QUALITY)
    try:
        with Image.open(BytesIO(ref + t)) as img:
            img.load()
            rek = _rek(img)
    except Exception:  # noqa: BLE001 - a frame the scan does not fill
        return None, "onleesbaar"
    out = kop(w, h, sub, _kwaliteit(rek)) + t if rek > 1.01 else ref + t
    if not out.rstrip(b"\x00").endswith(b"\xff\xd9"):
        out = out + b"\xff\xd9"
    return out, "v2"
