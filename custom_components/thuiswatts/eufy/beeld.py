"""From a P2P video stream to what the resident sees (DIR-2223): one JPEG for a fresh picture, or a live Annex-B
stream for Home Assistant's own go2rtc (WebRTC to the browser). Show only.

A JPEG is made by Home Assistant's own ffmpeg (the one its ffmpeg integration uses), never by a package of ours.
The live stream is served on Home Assistant's own web server at a path with a secret per start; go2rtc reads raw
H.264 or H.265 that begins with a start code and a parameter set (go2rtc pkg/magic/bitstream, versions 1.9.9 to 1.10,
read only).
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
import logging
import shutil

from .p2p import Beeld, nal_starts

_LOGGER = logging.getLogger(__name__)

JPEG_MAX_S = 15
JPEG_BREEDTE = 1280


def ffmpeg_pad(hass) -> str | None:
    """Home Assistant's ffmpeg binary (its ffmpeg integration), else the one on the path, else none."""
    try:
        from homeassistant.components.ffmpeg import get_ffmpeg_manager

        return get_ffmpeg_manager(hass).binary
    except Exception:  # noqa: BLE001 - ffmpeg integration not loaded: fall back to the path
        return shutil.which("ffmpeg")


def vier_byte_start(data: bytes) -> bytes:
    """go2rtc's bitstream reader wants 00 00 00 01 at the very start."""
    if data.startswith(b"\0\0\0\x01"):
        return data
    if data.startswith(b"\0\0\x01"):
        return b"\0" + data
    return data


def begint_met_parameters(data: bytes) -> bool:
    """An H.264 SPS or an H.265 VPS right after the first start code: where a decoder (and go2rtc) can begin."""
    starts = nal_starts(data[:64])
    if not starts or starts[0] >= len(data):
        return False
    b = data[starts[0]]
    return (b & 0x1F) == 7 or ((b >> 1) & 0x3F) == 32


async def jpeg(binary: str | None, beeld: Beeld) -> bytes | None:
    """One keyframe to one JPEG (at most JPEG_BREEDTE wide). None when ffmpeg is missing or cannot read it."""
    if not binary or not beeld.keyframe:
        return None
    fmt = "hevc" if beeld.codec == "h265" else "h264"
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "-hide_banner", "-loglevel", "error", "-f", fmt, "-i", "pipe:0", "-frames:v", "1",
            "-vf", f"scale='min({JPEG_BREEDTE},iw)':-2", "-q:v", "4", "-f", "image2", "-c:v", "mjpeg", "pipe:1",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except OSError:
        return None
    try:
        async with asyncio.timeout(JPEG_MAX_S):
            uit, _ = await proc.communicate(beeld.data)
    except TimeoutError:
        with suppress(ProcessLookupError):
            proc.kill()
        return None
    return uit if proc.returncode == 0 and uit[:3] == b"\xff\xd8\xff" else None


class LiveVoeding:
    """The units of one live session for the readers of our HTTP path (go2rtc). A reader starts at a keyframe."""

    def __init__(self) -> None:
        self._lezers: list[asyncio.Queue[bytes | None]] = []
        self.codec: str | None = None
        self.laatste_key: bytes | None = None
        self.gelezen = 0

    def lezer(self) -> asyncio.Queue[bytes | None]:
        q: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=120)
        if self.laatste_key:
            q.put_nowait(self.laatste_key)
        self._lezers.append(q)
        return q

    def weg(self, q: asyncio.Queue[bytes | None]) -> None:
        with suppress(ValueError):
            self._lezers.remove(q)

    def zet(self, beeld: Beeld) -> None:
        data = vier_byte_start(beeld.data)
        if beeld.keyframe and begint_met_parameters(data):
            self.laatste_key = data
            self.codec = beeld.codec or self.codec
        elif self.laatste_key is None:
            return  # nothing a reader can start on yet
        for q in list(self._lezers):
            if q.full():  # a slow reader skips to the next keyframe rather than grow without end
                while not q.empty():
                    q.get_nowait()
                if not (beeld.keyframe and begint_met_parameters(data)):
                    continue
            q.put_nowait(data)

    def stop(self) -> None:
        for q in list(self._lezers):
            with suppress(asyncio.QueueFull):
                q.put_nowait(None)
        self._lezers.clear()
