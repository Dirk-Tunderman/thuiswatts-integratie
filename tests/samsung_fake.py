"""A fake Samsung washer/dryer that speaks the real local protocol, for tests.

Not production code. It stands up a DTLS server (pyOpenSSL) that REQUESTS a client
certificate and does not verify it — exactly how the real appliances behave on the
units localthings and SmartThings-Local tested — and answers CoAP/OCF over it:
/oic/res, /oic/d and the laundry resources of a real Samsung recording, with Samsung's own
hrefs and property names (tests/fixtures/samsung_echt.json, DIR-2075-13), plus the writes a
real board takes: Run/Pause/Ready and power where the model allows it. It can also answer the OCF multicast discovery on 5683,
advertising its own secure endpoint, so the integration finds it with no IP typed.

This lets the whole local route be walked headless (and on a throwaway HA) without a
real machine. Since DIR-2075-13 the names are a real machine's, not the ones client.py reads
(before, both used the same invented names, so the tests proved only the protocol).
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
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


REAL = json.loads((Path(__file__).resolve().parent / "fixtures" / "samsung_echt.json").read_text())
DA = "x.com.samsung.da."


class FakeWasher:
    """A washer (or dryer) on 127.0.0.1:<port>, DTLS + CoAP/OCF, with the resources of a real
    Samsung recording (tests/fixtures/samsung_echt.json): Samsung's own hrefs and property names."""

    def __init__(self, kind: str = "wasmachine", *, model: str = "WW90T554AAE", name: str = "Wasmachine",
                 remote: bool = True, power_allowed: bool = False, close_after_post: bool = False) -> None:
        self.kind = kind
        self.model = model
        self.name = name
        self.uuid = "11111111-2222-3333-4444-555555555555"
        self.reps: dict[str, dict[str, Any]] = copy.deepcopy(REAL[kind])
        self.reps["/wm/setinfo/vs/0"][DA + "isModelSettingPowerOnOff"] = "true" if power_allowed else "false"
        self.remote_enabled = remote
        self.close_after_post = close_after_post
        self.writes: list[tuple[str, Any]] = []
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

    # --- resource model (Samsung's own names) ---
    @property
    def _dev_rt(self) -> str:
        return "oic.d.washer" if self.kind == "wasmachine" else "oic.d.dryer"

    @property
    def remote_enabled(self) -> bool:
        return bool(self.reps["/remotectrl/0"]["value"])

    @remote_enabled.setter
    def remote_enabled(self, on: bool) -> None:
        self.reps["/remotectrl/0"] = {"value": on}
        self.reps["/remotectrl/vs/0"] = {DA + "remoteControlEnabled": "true" if on else "false"}

    @property
    def machine_state(self) -> str:
        return self.reps["/operational/state/vs/0"][DA + "state"]

    @property
    def power(self) -> bool:
        return bool(self.reps["/power/0"]["value"])

    def set_power(self, on: bool) -> None:
        self.reps["/power/0"] = {"value": on}
        self.reps["/power/vs/0"] = {DA + "power": "On" if on else "Off"}

    def _oic_res(self, secure_port: int) -> list[dict[str, Any]]:
        """/oic/res as a real Samsung answers it (IoTivity form): the secure port in the doxm link's
        "p", the device type only on /oic/d, the laundry resources not listed at all."""
        links = copy.deepcopy(REAL["oic_res_links"])
        for link in links:
            if link["href"] == "/oic/d":
                link["rt"] = ["oic.wk.d", self._dev_rt]
            if link.get("p", {}).get("sec"):
                link["p"]["port"] = secure_port
        return [{"di": self.uuid, "links": links}]

    def _handle_coap(self, msg: coap.Message) -> coap.Message:
        path = msg.path
        ans = coap.Message(type=coap.ACK, code=coap.CONTENT, mid=msg.mid, token=msg.token)
        ans.add(coap.CONTENT_FORMAT, coap.CBOR)
        if path == "/oic/res":
            ans.payload = cbor.dumps(self._oic_res(self.port))
        elif path == "/oic/d":
            ans.payload = cbor.dumps({"di": self.uuid, "n": self.name, "dmno": self.model, "rt": ["oic.wk.d", self._dev_rt]})
        elif path in self.reps:
            if msg.code == coap.POST:
                try:
                    body = cbor.loads(msg.payload)
                except cbor.CborError:
                    body = None
                self.writes.append((path, body))
                self._write(path, body if isinstance(body, dict) else {})
                ans.code = coap.CHANGED
            ans.payload = cbor.dumps(self.reps[path])
        else:
            return coap.Message(type=coap.ACK, code=coap.code(4, 4), mid=msg.mid, token=msg.token)  # 4.04
        return ans

    def _write(self, path: str, body: dict[str, Any]) -> None:
        """What a real board does with a write, as far as localthings documents it: start and pause only
        with Smart Control on, stop always; power only where isModelSettingPowerOnOff allows it, else the
        write is taken and ignored."""
        if path == "/operational/state/vs/0":
            want = body.get(DA + "state")
            if want in ("Run", "Pause") and not self.remote_enabled:
                return
            if want in ("Run", "Pause", "Ready"):
                self.set_machine(want)
        elif path in ("/power/0", "/power/vs/0"):
            if self.reps["/wm/setinfo/vs/0"].get(DA + "isModelSettingPowerOnOff") == "false":
                return
            on = body.get("value") if path == "/power/0" else body.get(DA + "power") == "On"
            if isinstance(on, bool):
                self.set_power(on)

    def set_machine(self, state: str, *, remaining: str = "01:30:00", progress: str | None = None, pct: str = "35") -> None:
        """Ready, Run or Pause, the way a real board shows it (Ready reloads the whole course time)."""
        op = self.reps["/operational/state/vs/0"]
        op[DA + "state"] = state
        if state == "Run":
            op[DA + "progress"] = progress or ("Wash" if self.kind == "wasmachine" else "Drying")
            op[DA + "remainingTime"] = remaining
            op[DA + "progressPercentage"] = pct
            self.set_power(True)
        elif state == "Ready":
            op[DA + "progress"] = "None"
            op[DA + "remainingTime"] = "01:13:00"
            op[DA + "progressPercentage"] = "1"

    def finish(self) -> None:
        """A finished cycle on real firmware: state can stay Run, progress Finish, time frozen at 00:01:00."""
        op = self.reps["/operational/state/vs/0"]
        op[DA + "state"], op[DA + "progress"], op[DA + "remainingTime"] = "Run", "Finish", "00:01:00"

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
            if self.close_after_post and msg.code == coap.POST:
                # some boards end the DTLS session after a write (SmartThings-Local README)
                with contextlib.suppress(SSL.Error):
                    conn.shutdown()
                self._flush(conn, addr)
                self._peers.pop(addr, None)
                break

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
                {"anchor": anchor, "href": "/operational/state/vs/0", "rt": ["x.com.samsung.da.operation"], "if": ["oic.if.a"], "eps": eps},
            ])
            self._mcast_transport.sendto(reply.encode(), addr)
            return
        reply.payload = cbor.dumps(self._oic_res(self.port))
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
