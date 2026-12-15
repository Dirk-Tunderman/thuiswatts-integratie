"""A small CBOR codec (RFC 8949): the payload format of OCF resources.

Our own code (P8: no foreign package). Enough for what a washing machine or dryer
sends and what we send to it: integers, byte and text strings, arrays, maps,
tags (the tag is dropped, the value kept), true, false, null and floats.
Indefinite lengths are read, never written.
"""

from __future__ import annotations

import struct
from typing import Any

MAX_DEPTH = 32
MAX_ITEMS = 10_000


class CborError(ValueError):
    """The bytes are not CBOR we can read."""


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    if value < 0x100:
        return bytes([major << 5 | 24, value])
    if value < 0x10000:
        return bytes([major << 5 | 25]) + value.to_bytes(2, "big")
    if value < 0x100000000:
        return bytes([major << 5 | 26]) + value.to_bytes(4, "big")
    return bytes([major << 5 | 27]) + value.to_bytes(8, "big")


def dumps(value: Any) -> bytes:
    """Encode a plain value: bool, None, int, float, str, bytes, list, tuple, dict."""
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, float):
        return b"\xfb" + struct.pack(">d", value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (bytes, bytearray)):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(dumps(v) for v in value)
    if isinstance(value, dict):
        return _head(5, len(value)) + b"".join(dumps(k) + dumps(v) for k, v in value.items())
    raise TypeError(f"cannot encode {type(value).__name__} as CBOR")


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.items = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise CborError("truncated")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def argument(self, info: int) -> int | None:
        if info < 24:
            return info
        if info in (24, 25, 26, 27):
            return int.from_bytes(self.take(1 << (info - 24)), "big")
        if info == 31:
            return None  # indefinite
        raise CborError("bad additional info")

    def item(self, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise CborError("too deep")
        self.items += 1
        if self.items > MAX_ITEMS:
            raise CborError("too many items")
        first = self.take(1)[0]
        major, info = first >> 5, first & 0x1F
        if major == 7:
            return self.simple(info)
        arg = self.argument(info)
        if major == 0:
            return arg
        if major == 1:
            return -1 - arg
        if major in (2, 3):
            if arg is None:
                chunks = []
                while self.data[self.pos : self.pos + 1] != b"\xff":
                    chunk = self.item(depth + 1)
                    chunks.append(chunk.encode() if isinstance(chunk, str) else chunk)
                self.take(1)
                raw = b"".join(chunks)
            else:
                raw = self.take(arg)
            if major == 2:
                return raw
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as err:
                raise CborError("bad text") from err
        if major == 4:
            out = []
            if arg is None:
                while self.data[self.pos : self.pos + 1] != b"\xff":
                    out.append(self.item(depth + 1))
                self.take(1)
            else:
                if arg > MAX_ITEMS:
                    raise CborError("array too long")
                out = [self.item(depth + 1) for _ in range(arg)]
            return out
        if major == 5:
            out_map: dict[Any, Any] = {}
            count = 0
            while True:
                if arg is None:
                    if self.data[self.pos : self.pos + 1] == b"\xff":
                        self.take(1)
                        break
                elif count >= arg:
                    break
                key = self.item(depth + 1)
                if isinstance(key, (list, dict)):
                    key = repr(key)
                out_map[key] = self.item(depth + 1)
                count += 1
                if count > MAX_ITEMS:
                    raise CborError("map too long")
            return out_map
        if major == 6:
            return self.item(depth + 1)  # a tag: keep the value
        raise CborError("bad major type")

    def simple(self, info: int) -> Any:
        if info == 20:
            return False
        if info == 21:
            return True
        if info in (22, 23):
            return None
        if info == 24:
            self.take(1)
            return None
        if info == 25:
            return struct.unpack(">e", self.take(2))[0]
        if info == 26:
            return struct.unpack(">f", self.take(4))[0]
        if info == 27:
            return struct.unpack(">d", self.take(8))[0]
        if info < 20:
            return None
        raise CborError("bad simple value")


def loads(data: bytes) -> Any:
    """Decode one CBOR item; an empty payload is None."""
    if not data:
        return None
    reader = _Reader(bytes(data))
    value = reader.item()
    if reader.pos != len(reader.data):
        raise CborError("trailing bytes")
    return value
