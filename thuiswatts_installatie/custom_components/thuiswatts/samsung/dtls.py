"""A DTLS 1.2 client over asyncio UDP, with pyOpenSSL (part of Home Assistant itself).

Our own code (P8). OpenSSL does the cryptography through memory BIOs; this module
moves its records over one UDP socket, keeps every datagram under the MTU, and
runs OpenSSL's retransmission timer. On top: CoAP requests with a token,
confirmable retransmission and Block2 for long answers.
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
import logging
import random
import re
from typing import Any

from OpenSSL import SSL

from . import coap

_LOGGER = logging.getLogger(__name__)

MTU = 1200  # bytes of DTLS per datagram: fits any home network
# DIR-2207: was 15 s. Some washers and dryers leave Wi-Fi for about ten seconds after their
# own handshake flight (SmartThings-Local #20); 35 s covers OpenSSL's retransmissions at
# 1, 2, 4, 8 and 16 s, so a device that comes back still gets our next one.
HANDSHAKE_TIMEOUT = 35.0
ACK_TIMEOUT = 2.0  # CoAP's first retransmission
MAX_RETRANSMIT = 3
SEPARATE_TIMEOUT = 20.0  # after an empty ACK the answer comes as a message of its own (RFC 7252 5.2.2)
MAX_BODY = 256_000  # one resource, all blocks together
COAP_LOG = 12  # the last messages a failed read reports (DIR-2207-2)
RECORD_HEADER = 13


class DtlsError(Exception):
    """The handshake or the session failed. `reason` is a short word for the report."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def split_records(data: bytes) -> list[bytes]:
    """The DTLS records in OpenSSL's output, each whole (a memory BIO loses the datagram borders)."""
    records, pos = [], 0
    while pos + RECORD_HEADER <= len(data):
        length = int.from_bytes(data[pos + 11 : pos + 13], "big")
        end = pos + RECORD_HEADER + length
        records.append(data[pos:end])
        pos = end
    if pos < len(data):
        records.append(data[pos:])
    return records


def pack(records: list[bytes]) -> list[bytes]:
    """One DTLS record per datagram (DIR-2207).

    TizenRT on the appliances drops a datagram that holds more than one record
    (SmartThings-Local, coap.split_dtls: "send each as its own UDP datagram or TizenRT
    drops them"). We used to put records together up to the MTU, so our second flight
    (certificate, key exchange, Finished) never arrived and Joost's machines timed out.
    set_ciphertext_mtu keeps every record under the MTU."""
    return [r for r in records if r]


HANDSHAKE_NAMES = {
    0: "HelloRequest", 1: "ClientHello", 2: "ServerHello", 3: "HelloVerifyRequest", 11: "Certificate",
    12: "ServerKeyExchange", 13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify",
    16: "ClientKeyExchange", 20: "Finished",
}


def last_message(data: bytes) -> str | None:
    """The name of the last DTLS message in a datagram from the device (DIR-2207), for the report.

    Handshake records in epoch 0 are readable (their type); a handshake record after the
    device's ChangeCipherSpec is encrypted, and in a handshake that is its Finished."""
    name = None
    for record in split_records(data):
        if len(record) < RECORD_HEADER:
            continue
        ctype, epoch = record[0], int.from_bytes(record[3:5], "big")
        if ctype == 20:
            name = "ChangeCipherSpec"
        elif ctype == 21:
            name = "Alert" if epoch else f"Alert {record[RECORD_HEADER + 1] if len(record) > RECORD_HEADER + 1 else '?'}"
        elif ctype == 23:
            name = "Data"
        elif ctype == 22 and epoch:
            name = "Finished"
        elif ctype == 22:
            body, pos = record[RECORD_HEADER:], 0
            while pos + 12 <= len(body):
                name = HANDSHAKE_NAMES.get(body[pos], f"Handshake {body[pos]}")
                pos += 12 + int.from_bytes(body[pos + 9 : pos + 12], "big")
    return name


def _connection(context: SSL.Context) -> SSL.Connection:
    """An OpenSSL client that keeps its records under MTU.

    Without OP_NO_QUERY_MTU OpenSSL ignores the MTU we set: it asks the memory BIO, which knows
    none, and falls back to records of 256 bytes (SmartThings-Local, _new_dtls_connection; ours
    sent the certificate in nine datagrams). The option needs an MTU, so the two stay together."""
    context.set_options(SSL.OP_NO_QUERY_MTU)
    conn = SSL.Connection(context, None)
    conn.set_connect_state()
    conn.set_ciphertext_mtu(MTU)
    return conn


def client_hello(context: SSL.Context) -> list[bytes]:
    """The first flight of a handshake with this context (the ClientHello), as datagrams.

    The per-IP sweep sends exactly this to a port (DIR-2207): a DTLS server answers it at once
    (HelloVerifyRequest, ServerHello or an alert), so only a port that really answers counts as
    live. Nothing more is sent; no session is kept."""
    conn = _connection(context)
    with suppress(SSL.WantReadError):
        conn.do_handshake()
    data = b""
    while True:
        try:
            chunk = conn.bio_read(65536)
        except SSL.WantReadError:
            break
        if not chunk:
            break
        data += chunk
    return pack(split_records(data))


_NOT_SAFE = re.compile(r"[^\w .:-]")


def openssl_text(detail: str) -> str | None:
    """OpenSSL's own words for a failed handshake, short and with nothing else (DIR-2207).

    'sslv3 alert handshake failure' means the device sent the alert (it refused us);
    words without 'alert', such as 'wrong version number', are OpenSSL's on our side.
    The detail is str(SSL.Error): [('SSL routines', '', '<reason>')]; we keep the last reason.
    """
    parts = re.findall(r"'([^']*)'\)", detail or "")
    if not parts:
        return None  # not an OpenSSL error (a timeout, a CoAP refusal): nothing of OpenSSL to say
    text = _NOT_SAFE.sub("", parts[-1]).strip()[:60]
    return text or None


def device_alert(detail: str) -> bool:
    """True when the device itself sent the alert (OpenSSL says 'alert' for a received one)."""
    return "alert" in (openssl_text(detail) or "")


def alert_reason(err: Exception) -> str:
    """A short word for what OpenSSL said, for the report: what refused what."""
    text = str(err).lower()
    for needle, reason in (
        ("unknown ca", "unknown_ca"),
        ("bad certificate", "bad_certificate"),
        ("certificate unknown", "certificate_unknown"),
        ("unsupported certificate", "unsupported_certificate"),
        ("handshake failure", "handshake_failure"),
        ("access denied", "access_denied"),
        ("decrypt error", "decrypt_error"),
        ("no shared cipher", "no_shared_cipher"),
        ("insufficient security", "insufficient_security"),
        ("wrong version", "protocol_version"),
        ("protocol version", "protocol_version"),
        ("certificate verify failed", "device_certificate"),
    ):
        if needle in text:
            return reason
    return "tls_error"


@dataclass
class _Exchange:
    """One request that waits for its answer."""

    mid: int
    future: asyncio.Future
    acked: asyncio.Event  # an empty ACK came: the device has the request, the answer follows
    offset: int = 0  # the byte offset of the block we asked for

    def fits(self, msg: coap.Message) -> bool:
        """False for a repeat of an earlier block: every block of a transfer has the same token."""
        if msg.klass != 2:
            return True
        block = msg.option_int(coap.BLOCK2)
        if block is None:
            return self.offset == 0
        num, _more, size = coap.read_block(block)
        return num * size == self.offset


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, on_data: Callable[[bytes], None], on_lost: Callable[[], None]) -> None:
        self.on_data = on_data
        self.on_lost = on_lost
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.on_data(data)

    def error_received(self, exc: Exception) -> None:
        _LOGGER.debug("Samsung UDP error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        self.on_lost()


class DtlsSession:
    """One DTLS session with one device, and CoAP over it."""

    def __init__(self, host: str, port: int, context: SSL.Context) -> None:
        self.host = host
        self.port = port
        self._ssl = _connection(context)
        self._udp: _Udp | None = None
        self._ready = asyncio.Event()
        self._failed: DtlsError | None = None
        self._timer: asyncio.TimerHandle | None = None
        self._waiting: dict[bytes, _Exchange] = {}
        self._mid = random.randint(0, 0xFFFF)
        self._closed = False
        self.peer_certificate: Any = None
        self.on_notify: Callable[[coap.Message], None] | None = None
        # DIR-2207: how far a handshake came, for the report when it stops
        self.last_from_device: str | None = None
        self.datagrams_in = 0
        self.datagrams_out = 0
        self._started: float | None = None
        self.handshake_s: float | None = None
        # DIR-2207-2: what the device said in CoAP, and whether it was an answer to us
        self.coap_in: deque[dict[str, Any]] = deque(maxlen=COAP_LOG)
        self.coap_count = 0

    def trace(self) -> dict[str, Any]:
        """How far this session came (DIR-2207): the device's last message, OpenSSL's state,
        the datagrams each way, the handshake time when it finished, and the CoAP messages
        the device sent (cn: how many, co: the last ones). Never an address."""
        state = None
        with suppress(Exception):
            raw = self._ssl.get_state_string()
            state = _NOT_SAFE.sub("", raw.decode("ascii", "replace") if isinstance(raw, bytes) else str(raw)).strip()[:40] or None
        return {"lb": self.last_from_device, "ts": state, "pi": self.datagrams_in, "pu": self.datagrams_out, "hd": self.handshake_s,
                "cn": self.coap_count, "co": list(self.coap_in)}

    # --- the socket and OpenSSL ---
    async def connect(self, timeout: float | None = None) -> None:
        timeout = HANDSHAKE_TIMEOUT if timeout is None else timeout
        loop = asyncio.get_running_loop()
        self._started = loop.time()
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: _Udp(self._received, self._lost), remote_addr=(self.host, self.port)
        )
        self._udp = protocol
        self._step()
        try:
            async with asyncio.timeout(timeout):
                await self._ready.wait()
        except TimeoutError:
            self.close()
            raise DtlsError("timeout", "no handshake answer") from None
        if self._failed:
            self.close()
            raise self._failed
        self.handshake_s = round(loop.time() - self._started, 1)
        with suppress(Exception):
            self.peer_certificate = self._ssl.get_peer_certificate()

    def _flush(self) -> None:
        data = b""
        while True:
            try:
                chunk = self._ssl.bio_read(65536)
            except SSL.WantReadError:
                break
            if not chunk:
                break
            data += chunk
        if data and self._udp and self._udp.transport:
            for datagram in pack(split_records(data)):
                self._udp.transport.sendto(datagram)
                self.datagrams_out += 1

    def _arm_timer(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None
        if self._ready.is_set() or self._closed:
            return
        wait = self._ssl.DTLSv1_get_timeout()
        if wait is not None:
            self._timer = asyncio.get_running_loop().call_later(max(wait, 0.05), self._on_timer)

    def _on_timer(self) -> None:
        self._timer = None
        with suppress(SSL.Error):
            self._ssl.DTLSv1_handle_timeout()
        self._flush()
        self._arm_timer()

    def _step(self) -> None:
        """Drive the handshake one step."""
        try:
            self._ssl.do_handshake()
        except SSL.WantReadError:
            self._flush()
            self._arm_timer()
            return
        except SSL.Error as err:
            self._flush()  # the alert, so the device can drop its side
            self._failed = DtlsError(alert_reason(err), str(err)[:200])
            self._ready.set()
            return
        self._flush()
        self._ready.set()

    def _received(self, data: bytes) -> None:
        if self._closed:
            return
        self.datagrams_in += 1
        self.last_from_device = last_message(data) or self.last_from_device
        self._ssl.bio_write(data)
        if not self._ready.is_set():
            self._step()
            if not self._ready.is_set():
                return
        while True:
            try:
                plain = self._ssl.recv(65536)
            except SSL.WantReadError:
                break
            except SSL.ZeroReturnError:
                self._lost()
                break
            except SSL.Error as err:
                _LOGGER.debug("Samsung DTLS read error: %s", err)
                break
            if not plain:
                break
            self._on_coap(plain)
        self._flush()

    def _lost(self) -> None:
        if self._closed:
            return
        self._closed = True
        for exchange in self._waiting.values():
            if not exchange.future.done():
                exchange.future.set_exception(DtlsError("closed", "session lost"))
        self._waiting.clear()

    def close(self) -> None:
        if self._timer:
            self._timer.cancel()
        if not self._closed and self._ready.is_set() and not self._failed:
            with suppress(SSL.Error):
                self._ssl.shutdown()
            self._flush()
        self._lost()
        if self._udp and self._udp.transport:
            self._udp.transport.close()

    @property
    def closed(self) -> bool:
        return self._closed

    # --- CoAP ---
    def _on_coap(self, data: bytes) -> None:
        self.coap_count += 1
        try:
            msg = coap.decode(data)
        except coap.CoapError:
            self.coap_in.append({"t": "?", "l": len(data)})
            return
        if msg.code == 0:  # an empty message has no token: it belongs to a request by its message id
            exchange = next((e for e in self._waiting.values() if e.mid == msg.mid), None) if msg.type in (coap.ACK, coap.RST) else None
        else:
            exchange = self._waiting.get(msg.token)
        self._note(msg, exchange is not None, len(data))
        if msg.type == coap.CON:
            # an answer or a notification: acknowledge it; an empty CON is a ping, answered with a reset (RFC 7252 4.3)
            self._send(coap.Message(type=coap.RST if msg.code == 0 else coap.ACK, code=0, mid=msg.mid))
        if msg.code == 0:
            if exchange is not None and msg.type == coap.ACK:
                exchange.acked.set()  # the answer comes separately
            elif exchange is not None and not exchange.future.done():
                exchange.future.set_exception(DtlsError("reset", "the device reset the request"))
            return
        if exchange is not None:
            if not exchange.future.done() and exchange.fits(msg):
                exchange.future.set_result(msg)
        elif self.on_notify is not None and msg.option(coap.OBSERVE) is not None:
            self.on_notify(msg)

    def _note(self, msg: coap.Message, ours: bool, length: int) -> None:
        """Keep what kind of message this was, for the report (DIR-2207-2): its type, code, whether it
        belongs to our request, its length and its block. Never its content."""
        note: dict[str, Any] = {"t": ("CON", "NON", "ACK", "RST")[msg.type], "c": msg.code_text, "k": ours, "l": length}
        block = msg.option_int(coap.BLOCK2)
        if block is not None:
            num, more, size = coap.read_block(block)
            note["b"] = [num, int(more), size]
        self.coap_in.append(note)

    def _send(self, msg: coap.Message) -> None:
        if self._closed:
            raise DtlsError("closed", "session lost")
        self._ssl.send(msg.encode())
        self._flush()

    def next_mid(self) -> int:
        self._mid = (self._mid + 1) & 0xFFFF
        return self._mid

    async def request(self, msg: coap.Message, timeout: float = ACK_TIMEOUT, *, offset: int = 0) -> coap.Message:
        """Send a confirmable request and wait for its answer: in the ACK, or as a message of its own.

        Without a sign of life the same message goes again; after an empty ACK the device has it, so
        we only wait. `offset` is where the asked block begins (get)."""
        msg.type = coap.CON
        msg.token = msg.token or coap.new_token()
        msg.mid = self.next_mid()
        exchange = _Exchange(msg.mid, asyncio.get_running_loop().create_future(), asyncio.Event(), offset)
        self._waiting[msg.token] = exchange
        acked = asyncio.ensure_future(exchange.acked.wait())
        try:
            wait = timeout
            for _attempt in range(MAX_RETRANSMIT + 1):
                self._send(msg)
                await asyncio.wait({exchange.future, acked}, timeout=wait, return_when=asyncio.FIRST_COMPLETED)
                if acked.done() and not exchange.future.done():
                    await asyncio.wait({exchange.future}, timeout=SEPARATE_TIMEOUT)
                    if not exchange.future.done():
                        raise DtlsError("timeout", f"{msg.path} acknowledged, no answer")
                if exchange.future.done():
                    return exchange.future.result()
                wait *= 2
            raise DtlsError("timeout", f"no answer to {msg.path}")
        finally:
            acked.cancel()
            if self._waiting.get(msg.token) is exchange:
                del self._waiting[msg.token]
            if exchange.future.done() and not exchange.future.cancelled():
                exchange.future.exception()  # seen, also when the caller was cancelled

    async def get(self, path: str, queries: tuple[str, ...] = (), options: list[tuple[int, Any]] | None = None) -> coap.Message:
        """GET a resource as CBOR; long answers are fetched block by block (Block2).

        Every block goes under one token (DIR-2207-2). Samsung's firmware keeps the transfer by its
        token: "a transfer that opens at NUM>0 under a token the server has not seen gets no reply at
        all" (SmartThings-Local, dtls_session.py). We used a new token per block, so /oic/res stopped
        after its first block. A device may answer in smaller blocks than 1024 bytes; we follow its size."""
        token = coap.new_token()
        body = b""
        size = 1024
        first: coap.Message | None = None
        while True:
            msg = coap.Message(code=coap.GET, token=token)
            for part in path.strip("/").split("/"):
                if part:
                    msg.add(coap.URI_PATH, part)
            for query in queries:
                msg.add(coap.URI_QUERY, query)
            msg.add(coap.ACCEPT, coap.CBOR)
            for number, value in options or []:
                msg.add(number, value)
            if body:
                msg.add(coap.BLOCK2, coap.block2(len(body) // size, False, size.bit_length() - 5))
            answer = await self.request(msg, offset=len(body))
            if first is not None and answer.klass != 2:
                raise DtlsError("blok", f"{path}: {answer.code_text} halfway")
            first = first or answer
            body += answer.payload
            block = answer.option_int(coap.BLOCK2)
            if block is None:
                break
            _num, more, size = coap.read_block(block)
            if not more:
                break
            if size > 1024 or len(answer.payload) != size or len(body) > MAX_BODY:
                raise DtlsError("blok", f"{path}: block of {len(answer.payload)} bytes, {len(body)} in total")
        first.payload = body
        return first

    async def post(self, path: str, payload: bytes, options: list[tuple[int, Any]] | None = None) -> coap.Message:
        msg = coap.Message(code=coap.POST, payload=payload)
        for part in path.strip("/").split("/"):
            if part:
                msg.add(coap.URI_PATH, part)
        msg.add(coap.ACCEPT, coap.CBOR)
        for number, value in options or []:
            msg.add(number, value)
        return await self.request(msg)
