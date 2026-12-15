"""CoAP messages (RFC 7252) as OCF devices speak them, over UDP or DTLS. Our own code (P8)."""

from __future__ import annotations

from dataclasses import dataclass, field
import secrets

# Types
CON, NON, ACK, RST = 0, 1, 2, 3

# Codes as (class << 5 | detail)
GET, POST, PUT, DELETE = 1, 2, 3, 4


def code(klass: int, detail: int) -> int:
    return klass << 5 | detail


CONTENT = code(2, 5)
CHANGED = code(2, 4)

# Options
OBSERVE = 6
URI_PATH = 11
CONTENT_FORMAT = 12
URI_QUERY = 15
ACCEPT = 17
BLOCK2 = 23
BLOCK1 = 27
SIZE2 = 28
OCF_ACCEPT_VERSION = 2049
OCF_CONTENT_VERSION = 2053

# Content formats
CBOR = 60
VND_OCF_CBOR = 10000

# OCF content format version 1.0.0 (OCF Core: major << 11 | minor << 6 | sub)
OCF_VERSION_1_0 = 0x0800


class CoapError(ValueError):
    """Not a CoAP message we can read."""


@dataclass
class Message:
    """One CoAP message."""

    type: int = CON
    code: int = GET
    mid: int = 0
    token: bytes = b""
    options: list[tuple[int, bytes]] = field(default_factory=list)
    payload: bytes = b""

    # --- building ---
    def add(self, number: int, value: bytes | str | int) -> Message:
        if isinstance(value, str):
            value = value.encode("utf-8")
        elif isinstance(value, int):
            value = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
        self.options.append((number, value))
        return self

    def option(self, number: int) -> bytes | None:
        return next((v for n, v in self.options if n == number), None)

    def option_int(self, number: int) -> int | None:
        value = self.option(number)
        return int.from_bytes(value, "big") if value is not None else None

    @property
    def path(self) -> str:
        return "/" + "/".join(v.decode("utf-8", "replace") for n, v in self.options if n == URI_PATH)

    @property
    def queries(self) -> list[str]:
        return [v.decode("utf-8", "replace") for n, v in self.options if n == URI_QUERY]

    @property
    def klass(self) -> int:
        return self.code >> 5

    @property
    def code_text(self) -> str:
        return f"{self.code >> 5}.{self.code & 0x1F:02d}"

    def encode(self) -> bytes:
        if len(self.token) > 8:
            raise CoapError("token too long")
        out = bytearray([0x40 | self.type << 4 | len(self.token), self.code])
        out += (self.mid & 0xFFFF).to_bytes(2, "big")
        out += self.token
        last = 0
        for number, value in sorted(self.options, key=lambda o: o[0]):
            delta, length = number - last, len(value)
            last = number
            head = bytearray([0])
            ext = bytearray()
            for shift, part in ((4, delta), (0, length)):
                if part < 13:
                    head[0] |= part << shift
                elif part < 269:
                    head[0] |= 13 << shift
                    ext.append(part - 13)
                else:
                    head[0] |= 14 << shift
                    ext += (part - 269).to_bytes(2, "big")
            out += head + ext + value
        if self.payload:
            out += b"\xff" + self.payload
        return bytes(out)


def decode(data: bytes) -> Message:
    """Read one CoAP message from a datagram."""
    if len(data) < 4 or data[0] >> 6 != 1:
        raise CoapError("not CoAP version 1")
    tkl = data[0] & 0x0F
    if tkl > 8 or len(data) < 4 + tkl:
        raise CoapError("bad token")
    msg = Message(type=data[0] >> 4 & 3, code=data[1], mid=int.from_bytes(data[2:4], "big"), token=bytes(data[4 : 4 + tkl]))
    pos, number = 4 + tkl, 0
    while pos < len(data):
        if data[pos] == 0xFF:
            msg.payload = bytes(data[pos + 1 :])
            break
        head = data[pos]
        pos += 1
        parts = []
        for nibble in (head >> 4, head & 0x0F):
            if nibble < 13:
                parts.append(nibble)
            elif nibble == 13:
                if pos >= len(data):
                    raise CoapError("truncated option")
                parts.append(data[pos] + 13)
                pos += 1
            elif nibble == 14:
                if pos + 2 > len(data):
                    raise CoapError("truncated option")
                parts.append(int.from_bytes(data[pos : pos + 2], "big") + 269)
                pos += 2
            else:
                raise CoapError("reserved option nibble")
        number += parts[0]
        if pos + parts[1] > len(data):
            raise CoapError("truncated option value")
        msg.options.append((number, bytes(data[pos : pos + parts[1]])))
        pos += parts[1]
    return msg


def new_token() -> bytes:
    return secrets.token_bytes(4)


def block2(num: int, more: bool, szx: int) -> int:
    """The value of a Block2 option."""
    return num << 4 | (8 if more else 0) | szx


def read_block(value: int) -> tuple[int, bool, int]:
    """(num, more, size) of a Block option value."""
    return value >> 4, bool(value & 8), 1 << ((value & 7) + 4)
