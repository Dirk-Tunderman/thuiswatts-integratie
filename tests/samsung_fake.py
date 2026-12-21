"""A fake Samsung appliance that speaks the real local protocol, for tests.

Not production code. It stands up a DTLS server (pyOpenSSL) that REQUESTS a client
certificate and does not verify it — exactly how the real appliances behave on the
units localthings and SmartThings-Local tested — and answers CoAP/OCF over it at the
REAL resource paths and property names from localthings' fixtures (DIR-2206):
/oic/res, /oic/d, /operational/state/vs/0, /power/vs/0, /remotectrl/vs/0,
/energy/consumption/vs/0, /information/vs/0, plus run/pause/stop writes. It can be any
appliance kind (washer, dryer, airco, fridge, oven, dishwasher). It also answers the OCF
multicast discovery, advertising its own secure endpoint, so the integration finds it with
no IP typed.

This lets the whole local route be walked headless (and on a throwaway HA) without a real
machine. The property NAMES and values are the ones from real device dumps; a real machine
confirms that these units accept our certificate (Joost's install is that measurement).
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
from thuiswatts.samsung import cbor, coap, discovery, dtls  # noqa: E402

MTU = 1200

# kind -> (oic.d device type, is a cycle appliance)
KIND_RT = {
    "wasmachine": ("oic.d.washer", True),
    "droger": ("oic.d.dryer", True),
    "vaatwasser": ("oic.d.dishwasher", True),
    "oven": ("oic.d.oven", True),
    "airco": ("oic.d.airconditioner", False),
    "koelkast": ("oic.d.refrigerator", False),
}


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


DTLS1_2 = 0xFEFD  # DTLS1_2_VERSION; pyOpenSSL has no name for it


class FakeWasher:
    """A Samsung appliance on 127.0.0.1:<port>, DTLS + CoAP/OCF, real resource names."""

    def __init__(self, kind: str = "wasmachine", *, model: str = "WW90T554AAE", name: str = "Wasmachine", remote: bool = True, power: bool = True, ciphers: str | None = None, tizen: bool = False, quiet: str | None = None) -> None:
        self.kind = kind
        # DIR-2207: tizen = drop a datagram that holds more than one DTLS record, as TizenRT on the real
        # appliances does (SmartThings-Local, coap.split_dtls: "send each as its own UDP datagram or TizenRT
        # drops them"). quiet = "handdruk": silent after its first flight; "lezen": the handshake, then no CoAP answer.
        self.tizen = tizen
        self.quiet = quiet
        self.dropped = 0
        self._silent: set[Any] = set()
        self.ciphers = ciphers  # DIR-2207: a device that offers other ciphers than the real appliances (None = OpenSSL's)
        self.model = model
        self.name = name
        self.uuid = "11111111-2222-3333-4444-555555555555"
        self.remote_enabled = remote
        self.power = power
        self.state = "Ready"      # x.com.samsung.da.state: Ready / Run / Pause
        self.progress = "None"    # x.com.samsung.da.progress
        self.remaining = "00:00:00"  # x.com.samsung.da.remainingTime "HH:MM:SS"
        self.pct = "0"
        self.inst_power = "-500"  # no live reading
        self.cum_power = "121100"  # Wh
        self.port = 0
        self._cert, self._key = _self_signed("fake-" + kind)
        self._peers: dict[Any, SSL.Connection] = {}
        self._ctx = self._context()
        self._transport: asyncio.DatagramTransport | None = None
        self._mcast_transport: asyncio.DatagramTransport | None = None

    def _context(self) -> SSL.Context:
        ctx = SSL.Context(SSL.DTLS_METHOD)
        ctx.set_verify(SSL.VERIFY_PEER, lambda *_: True)
        ctx.set_max_proto_version(DTLS1_2)  # the real appliances speak DTLS 1.2 only; else a 1.3 OpenSSL ignores cipher lists
        if self.ciphers:
            ctx.set_cipher_list(self.ciphers.encode())
        ctx.use_certificate(crypto.load_certificate(crypto.FILETYPE_PEM, self._cert))
        ctx.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, self._key))
        return ctx

    # --- resource model ---
    @property
    def _dev_rt(self) -> str:
        return KIND_RT.get(self.kind, ("oic.d.washer", True))[0]

    @property
    def _is_cycle(self) -> bool:
        return KIND_RT.get(self.kind, ("", False))[1]

    def _res_links(self) -> list[dict[str, Any]]:
        eps = [{"ep": f"coaps://127.0.0.1:{self.port}"}]
        links = [
            {"href": "/oic/d", "rt": ["oic.wk.d", self._dev_rt], "if": ["oic.if.r"], "eps": eps},
            {"href": "/power/vs/0", "rt": ["x.com.samsung.da.power"], "if": ["oic.if.rw"], "eps": eps},
            {"href": "/information/vs/0", "rt": ["x.com.samsung.da.information"], "if": ["oic.if.r"], "eps": eps},
            {"href": "/energy/consumption/vs/0", "rt": ["x.com.samsung.da.energy.consumption"], "if": ["oic.if.r"], "eps": eps},
        ]
        if self._is_cycle:
            links.append({"href": "/operational/state/vs/0", "rt": ["x.com.samsung.da.operation.state"], "if": ["oic.if.rw"], "eps": eps})
            links.append({"href": "/remotectrl/vs/0", "rt": ["x.com.samsung.da.remotecontrol"], "if": ["oic.if.r"], "eps": eps})
        return links

    def _operating(self) -> dict[str, Any]:
        return {
            "x.com.samsung.da.state": self.state,
            "x.com.samsung.da.progress": self.progress,
            "x.com.samsung.da.remainingTime": self.remaining,
            "x.com.samsung.da.progressPercentage": self.pct,
        }

    def _handle_coap(self, msg: coap.Message) -> coap.Message:
        path = msg.path
        ans = coap.Message(type=coap.ACK, code=coap.CONTENT, mid=msg.mid, token=msg.token)
        ans.add(coap.CONTENT_FORMAT, coap.CBOR)
        if path == "/oic/res":
            ans.payload = cbor.dumps([{"di": self.uuid, "links": self._res_links(), "rt": [self._dev_rt]}])
        elif path == "/oic/d":
            ans.payload = cbor.dumps({"di": self.uuid, "n": self.name, "dmno": self.model, "rt": ["oic.wk.d", self._dev_rt]})
        elif path == "/power/vs/0":
            ans.payload = cbor.dumps({"x.com.samsung.da.power": "On" if self.power else "Off"})
        elif path == "/information/vs/0":
            ans.payload = cbor.dumps({"x.com.samsung.da.description": self.model, "x.com.samsung.da.modelNum": f"DA_WM_TP2_20_COMMON|20233741|{self.model}"})
        elif path == "/energy/consumption/vs/0":
            ans.payload = cbor.dumps({"x.com.samsung.da.instantaneousPower": self.inst_power, "x.com.samsung.da.instantaneousPowerUnit": "W", "x.com.samsung.da.cumulativePower": self.cum_power, "x.com.samsung.da.cumulativeUnit": "Wh"})
        elif path == "/operational/state/vs/0" and self._is_cycle:
            if msg.code == coap.POST:
                try:
                    body = cbor.loads(msg.payload)
                except cbor.CborError:
                    body = None
                want = body.get("x.com.samsung.da.state") if isinstance(body, dict) else None
                if not self.remote_enabled and want != "Ready":
                    return coap.Message(type=coap.ACK, code=coap.code(4, 3), mid=msg.mid, token=msg.token)  # 4.03 Forbidden
                if want in ("Run", "Pause", "Ready"):
                    self.set_state(want)
                ans.code = coap.CHANGED
            ans.payload = cbor.dumps(self._operating())
        elif path == "/remotectrl/vs/0" and self._is_cycle:
            ans.payload = cbor.dumps({"x.com.samsung.da.remoteControlEnabled": "true" if self.remote_enabled else "false"})
        else:
            return coap.Message(type=coap.ACK, code=coap.code(4, 4), mid=msg.mid, token=msg.token)  # 4.04
        return ans

    def set_state(self, state: str) -> None:
        self.state = state
        if state == "Run":
            self.progress = "Wash" if self.kind == "wasmachine" else ("Drying" if self.kind == "droger" else "Run")
            if self.remaining in ("00:00:00", ""):
                self.remaining = "01:30:00"
            self.pct = "10"
        elif state == "Pause":
            self.progress = "Pause"
        elif state == "Ready":
            self.progress = "None"
            self.remaining = "00:00:00"
            self.pct = "0"

    def set_running(self, remaining_hhmmss: str = "01:30:00") -> None:
        self.state = "Run"
        self.remaining = remaining_hhmmss
        self.progress = "Wash" if self.kind == "wasmachine" else ("Drying" if self.kind == "droger" else "Run")
        self.pct = "40"

    def finish(self) -> None:
        self.state, self.progress, self.remaining, self.pct = "Ready", "Finish", "00:00:00", "100"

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
        if self.tizen and len(dtls.split_records(data)) > 1:
            self.dropped += 1
            return
        if addr in self._silent:
            return
        conn = self._conn_for(addr)
        conn.bio_write(data)
        try:
            conn.do_handshake()
        except SSL.WantReadError:
            self._flush(conn, addr)
            if self.quiet == "handdruk":
                self._silent.add(addr)
            return
        except SSL.Error:
            self._flush(conn, addr)
            self._peers.pop(addr, None)
            return
        self._flush(conn, addr)
        if self.quiet == "lezen":
            return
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

    async def start(self, *, v6: bool = False, port: int = 0, host: str = "127.0.0.1") -> int:
        """Bind the DTLS server (IPv4 `host`, loopback by default, or every IPv6 address); return the port."""
        loop = asyncio.get_running_loop()
        if v6:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.bind(("::", port))
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((host, port))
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
        links with an anchor, the device type on the /oic/d link (like a real OCF device)."""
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
                {"anchor": anchor, "href": "/power/vs/0", "rt": ["x.com.samsung.da.power"], "if": ["oic.if.rw"], "eps": eps},
            ])
            self._mcast_transport.sendto(reply.encode(), addr)
            return
        reply.payload = cbor.dumps([{"di": self.uuid, "links": [
            {"href": "/power/vs/0", "rt": ["x.com.samsung.da.power"], "eps": [{"ep": f"coaps://127.0.0.1:{self.port}"}]},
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
