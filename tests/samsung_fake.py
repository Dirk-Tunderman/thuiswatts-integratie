"""A fake Samsung washer/dryer that speaks the real local protocol, for tests.

Not production code. It stands up a DTLS server (pyOpenSSL) that REQUESTS a client
certificate and does not verify it — exactly how the real appliances behave on the
units localthings and SmartThings-Local tested — and answers CoAP/OCF over it:
/oic/res, /oic/d, the operating-state resource and a remote-control resource, plus
run/pause/stop writes. It can also answer the OCF multicast discovery on 5683,
advertising its own secure endpoint, so the integration finds it with no IP typed.

This lets the whole local route be walked headless (and on a throwaway HA) without a
real machine. The property NAMES it uses are the ones client.py reads; a real
machine confirms or corrects them (Joost's update is that measurement).
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import socket
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from OpenSSL import SSL, crypto

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "custom_components"))
from thuiswatts.samsung import cbor, coap, discovery  # noqa: E402

MTU = 1200


def _self_signed(cn: str) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()),
    )


class FakeWasher:
    """A washer (or dryer) on 127.0.0.1:<port>, DTLS + CoAP/OCF."""

    def __init__(self, kind: str = "wasmachine", *, model: str = "WW90T554AAE", name: str = "Wasmachine", remote: bool = True) -> None:
        self.kind = kind
        self.model = model
        self.name = name
        self.uuid = "11111111-2222-3333-4444-555555555555"
        self.remote_enabled = remote
        self.machine_state = "stop"
        self.job_state = "none"
        self.remaining = 0  # seconds
        self.port = 0
        self._mcast_port = 0
        self._cert, self._key = _self_signed("fake-" + kind)
        self._peers: dict[Any, SSL.Connection] = {}
        self._ctx = self._context()
        self._transport: asyncio.DatagramTransport | None = None
        self._mcast_transport: asyncio.DatagramTransport | None = None

    def _context(self) -> SSL.Context:
        ctx = SSL.Context(SSL.DTLS_METHOD)
        # Request the client's certificate but accept any signer: the appliance's own behaviour.
        ctx.set_verify(SSL.VERIFY_PEER, lambda *_: True)
        ctx.use_certificate(crypto.load_certificate(crypto.FILETYPE_PEM, self._cert))
        ctx.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, self._key))
        return ctx

    # --- resource model ---
    @property
    def _op_rt(self) -> str:
        return "x.com.st.washeroperatingstate" if self.kind == "wasmachine" else "x.com.st.dryeroperatingstate"

    @property
    def _dev_rt(self) -> str:
        return "oic.d.washer" if self.kind == "wasmachine" else "oic.d.dryer"

    def _operating(self) -> dict[str, Any]:
        res = {"rt": [self._op_rt], "if": ["oic.if.rw"], "machineState": self.machine_state, "remainingTime": self.remaining}
        res["washerJobState" if self.kind == "wasmachine" else "dryerJobState"] = self.job_state
        return res

    def _handle_coap(self, msg: coap.Message) -> coap.Message:
        path = msg.path
        ans = coap.Message(type=coap.ACK, code=coap.CONTENT, mid=msg.mid, token=msg.token)
        ans.add(coap.CONTENT_FORMAT, coap.CBOR)
        if path == "/oic/res":
            ans.payload = cbor.dumps([{"di": self.uuid, "links": [
                {"href": "/oic/d", "rt": ["oic.wk.d"], "if": ["oic.if.r"]},
                {"href": "/washer/operatingstate", "rt": [self._op_rt], "if": ["oic.if.rw"],
                 "eps": [{"ep": f"coaps://127.0.0.1:{self.port}"}]},
                {"href": "/washer/remote", "rt": ["x.com.samsung.da.remotecontrolstatus"], "if": ["oic.if.r"],
                 "eps": [{"ep": f"coaps://127.0.0.1:{self.port}"}]},
            ], "rt": [self._dev_rt]}])
        elif path == "/oic/d":
            ans.payload = cbor.dumps({"di": self.uuid, "n": self.name, "dmno": self.model,
                                      "rt": ["oic.wk.d", self._dev_rt]})
        elif path == "/washer/operatingstate":
            if msg.code == coap.POST:
                try:
                    body = cbor.loads(msg.payload)
                except cbor.CborError:
                    body = None
                want = body.get("machineState") if isinstance(body, dict) else None
                if not self.remote_enabled:
                    return coap.Message(type=coap.ACK, code=coap.code(4, 3), mid=msg.mid, token=msg.token)  # 4.03 Forbidden
                if want in ("run", "pause", "stop"):
                    self.set_machine(want)
                ans.code = coap.CHANGED
            ans.payload = cbor.dumps(self._operating())
        elif path == "/washer/remote":
            ans.payload = cbor.dumps({"rt": ["x.com.samsung.da.remotecontrolstatus"], "remoteControlEnabled": self.remote_enabled})
        else:
            return coap.Message(type=coap.ACK, code=coap.code(4, 4), mid=msg.mid, token=msg.token)  # 4.04
        return ans

    def set_machine(self, state: str) -> None:
        self.machine_state = state
        if state == "run":
            self.job_state = "wash" if self.kind == "wasmachine" else "drying"
            self.remaining = self.remaining or 3600
        elif state == "pause":
            self.job_state = "pause"
        elif state == "stop":
            self.job_state = "none"
            self.remaining = 0

    def finish(self) -> None:
        self.machine_state, self.job_state, self.remaining = "stop", "finish", 0

    # --- DTLS/UDP plumbing ---
    def _conn_for(self, addr: Any) -> SSL.Connection:
        conn = self._peers.get(addr)
        if conn is None:
            conn = SSL.Connection(self._ctx, None)
            conn.set_accept_state()
            conn.set_ciphertext_mtu(MTU)
            self._peers[addr] = conn
        return conn

    def _flush(self, conn: SSL.Connection, addr: Any) -> None:
        data = b""
        while True:
            try:
                chunk = conn.bio_read(65536)
            except SSL.WantReadError:
                break
            if not chunk:
                break
            data += chunk
        if data and self._transport:
            self._transport.sendto(data, addr)

    def _on_datagram(self, data: bytes, addr: Any) -> None:
        conn = self._conn_for(addr)
        conn.bio_write(data)
        try:
            conn.do_handshake()
        except SSL.WantReadError:
            self._flush(conn, addr)
            return
        except SSL.Error:
            self._flush(conn, addr)
            self._peers.pop(addr, None)
            return
        self._flush(conn, addr)
        while True:
            try:
                plain = conn.recv(65536)
            except (SSL.WantReadError, SSL.ZeroReturnError, SSL.Error):
                break
            if not plain:
                break
            try:
                msg = coap.decode(plain)
            except coap.CoapError:
                continue
            reply = self._handle_coap(msg)
            conn.send(reply.encode())
            self._flush(conn, addr)

    async def start(self, *, v6: bool = False) -> int:
        """Bind the DTLS server (IPv4 loopback, or every IPv6 address); return the port."""
        loop = asyncio.get_running_loop()
        if v6:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.bind(("::", 0))
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        proto = _Server(self._on_datagram)
        self._transport, _ = await loop.create_datagram_endpoint(lambda: proto, sock=sock)
        return self.port

    async def start_multicast(self, group: str = discovery.MCAST_GROUP, port: int = discovery.COAP_PORT) -> None:
        """Answer OCF multicast discovery, advertising our secure endpoint."""
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        discovery.join_multicast(sock, group)
        proto = _Server(self._on_mcast)
        self._mcast_transport, _ = await loop.create_datagram_endpoint(lambda: proto, sock=sock)

    async def start_multicast_v6(self, scope: int, group: str = "ff02::158", port: int = discovery.COAP_PORT) -> None:
        """Answer OCF discovery only over IPv6 multicast, in OCF 1.x form: a flat list of
        links with an anchor, the device type only on the /oic/d link (like a real OCF device)."""
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with contextlib.suppress(AttributeError, OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("::", port))
        discovery.join_multicast_v6(sock, group, scope)
        self.ocf1 = True
        proto = _Server(self._on_mcast)
        self._mcast_transport, _ = await loop.create_datagram_endpoint(lambda: proto, sock=sock)

    async def start_unicast(self, port: int) -> None:
        """Answer /oic/res only when asked straight at 127.0.0.1:port, never over multicast
        (like Joost's washer, DIR-2075-12: online, yet silent to every multicast)."""
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", port))
        proto = _Server(self._on_mcast)
        self._mcast_transport, _ = await loop.create_datagram_endpoint(lambda: proto, sock=sock)

    def _on_mcast(self, data: bytes, addr: Any) -> None:
        try:
            msg = coap.decode(data)
        except coap.CoapError:
            return
        if msg.path != "/oic/res" or self._mcast_transport is None:
            return
        reply = coap.Message(type=coap.NON, code=coap.CONTENT, mid=msg.mid, token=msg.token)
        reply.add(coap.CONTENT_FORMAT, coap.CBOR)
        if getattr(self, "ocf1", False):
            anchor = f"ocf://{self.uuid}"
            eps = [{"ep": f"coaps://[::1]:{self.port}"}]
            reply.payload = cbor.dumps([
                {"anchor": anchor, "href": "/oic/d", "rt": ["oic.wk.d", self._dev_rt], "if": ["oic.if.r"], "eps": eps},
                {"anchor": anchor, "href": "/washer/operatingstate", "rt": [self._op_rt], "if": ["oic.if.rw"], "eps": eps},
            ])
            self._mcast_transport.sendto(reply.encode(), addr)
            return
        reply.payload = cbor.dumps([{"di": self.uuid, "links": [
            {"href": "/washer/operatingstate", "rt": [self._op_rt],
             "eps": [{"ep": f"coaps://127.0.0.1:{self.port}"}]},
        ], "rt": [self._dev_rt]}])
        self._mcast_transport.sendto(reply.encode(), addr)

    def stop(self) -> None:
        if self._transport:
            self._transport.close()
        if self._mcast_transport:
            self._mcast_transport.close()


class _Server(asyncio.DatagramProtocol):
    def __init__(self, on_datagram) -> None:
        self.on_datagram = on_datagram

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.on_datagram(data, addr)
