"""The v2 picture of an Eufy push, opened without a key (DIR-2223), headless with the HA venv python (Pillow).

The fixtures are synthetic: a JPEG made here with Pillow (standard Huffman tables, as a camera's baseline encoder
writes them), its head replaced by random bytes behind "v2_eufysecurity:", cut at the two places the example
(mega-yfue eufy-sdk decodeImageV2.ts, read only) describes. A real v2 push from Joost's doorbell is the proof."""

from __future__ import annotations

from io import BytesIO
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from PIL import Image, ImageDraw  # noqa: E402

from thuiswatts.eufy import crypto  # noqa: E402
from thuiswatts.eufy.v2foto import DC_CHROMA, SOS_HEADER, V2_PREFIX, open_v2  # noqa: E402

PASS = FAIL = 0


def check(name: str, ok: bool, extra: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  ok  {name}")
    else:
        FAIL += 1
        print(f"FAIL  {name}  {extra}")


def beeld(w: int, h: int) -> Image.Image:
    img = Image.new("RGB", (w, h))
    px = img.load()
    for y in range(h):
        for x in range(w):
            px[x, y] = (x * 255 // w, y * 255 // h, 128)
    d = ImageDraw.Draw(img)
    d.rectangle([w // 5, h // 4, w // 2, h * 3 // 4], fill=(240, 30, 30))
    d.ellipse([w // 2, h // 6, w * 9 // 10, h // 2], fill=(20, 20, 220))
    return img


def jpeg(img: Image.Image, **kw) -> bytes:
    b = BytesIO()
    img.save(b, "JPEG", **kw)
    return b.getvalue()


def v2_van(j: bytes, cut: str) -> bytes:
    if cut == "chroma":
        i = j.find(DC_CHROMA)
    else:  # the DRI in front of the scan: the chroma tables are scrambled too
        i = j.rfind(SOS_HEADER) - 6
        assert j[i:i + 2] == b"\xff\xdd"
    return V2_PREFIX + os.urandom(i) + j[i:]


def gelijk(a: Image.Image, b: Image.Image) -> float:
    """Mean absolute difference per channel, 0..255, on a small copy."""
    a, b = a.convert("RGB").resize((64, 48)), b.convert("RGB").resize((64, 48))
    pa, pb = a.tobytes(), b.tobytes()
    return sum(abs(x - y) for x, y in zip(pa, pb)) / len(pa)


def main() -> None:
    print("v2 pictures, keyless")
    for (w, h), sub, q, rst, cut in [((176, 144), 0, 30, 0, "chroma"), ((320, 240), 2, 60, 0, "chroma"), ((264, 200), 1, 45, 0, "chroma"),
                                       ((640, 480), 2, 50, 4, "chroma"), ((320, 240), 0, 40, 2, "dri")]:
        orig = beeld(w, h)
        kw = {"quality": q, "subsampling": sub, "optimize": False}
        if rst:
            kw["restart_marker_blocks"] = rst
        j = jpeg(orig, **kw)
        blob = v2_van(j, cut)
        out, reden = open_v2(blob)
        naam = f"{w}x{h} sub {sub} q{q}{' rst' if rst else ''} cut {cut}"
        if out is None:
            check(naam, False, reden)
            continue
        with Image.open(BytesIO(out)) as img:
            img.load()
            # the scan only knows whole MCUs: a width that is no multiple of the MCU comes back rounded up (a grey edge)
            mw, mh = {0: (8, 8), 1: (16, 8), 2: (16, 16)}[sub]
            check(f"{naam}: size back (to the MCU)", img.size == (-(-w // mw) * mw, -(-h // mh) * mh), str(img.size))
            d = gelijk(img, orig)
            check(f"{naam}: the picture itself (mean diff {d:.1f})", d < 25, f"{d:.1f}")
    j = jpeg(beeld(176, 144), quality=30)
    jpg, reden = crypto.picture_met_reden(v2_van(j, "chroma"), "X")
    check("crypto: v2 now opens, reason v2", jpg is not None and reden == "v2")
    check("crypto: a plain JPEG says jpeg", crypto.picture_met_reden(j, None) == (j, "jpeg"))
    check("crypto: garbage behind v2 gives a reason, no picture", crypto.picture_met_reden(V2_PREFIX + os.urandom(3000), None)[0] is None)
    check("crypto: an html page says onbekend-formaat", crypto.picture_met_reden(b"<html>", None) == (None, "jpeg-onbekend-formaat"))
    print(f"\n{PASS} ok, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
