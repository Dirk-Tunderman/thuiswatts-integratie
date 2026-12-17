"""Find Samsung washing machines and dryers on the house's own network.

Our own code (P8). OCF's own way: a CoAP multicast GET for /oic/res. Every OCF device
answers from its own address with its resource list; a secure device lists its coaps
endpoint (the DTLS port) in each link's "eps". We keep the washers and dryers, with the
address and the secure port we read from the device itself, so the resident never
types an IP (P2, P7). Nothing is written; this only asks who is there.

Where we ask (DIR-2075-11, measured at Joost: one IPv4 multicast on the default
interface got no washer or dryer in 38 hours):
  - IPv4 224.0.1.187:5683 on the default interface and on every IPv4 address HA uses
    (HA's own network settings);
  - IPv6 ff02::158 and ff03::158 on every interface: OCF requires IPv6 and leaves IPv4
    optional, so a machine may only answer there;
  - each request twice, a second apart: UDP may drop one.
What came back is counted (no address ever leaves the house): how many answers per IP
version, how many OCF devices, which device types. That count is the measurement when
nothing is found: no answer at all, or answers without a washer or dryer.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextlib import suppress
import logging
import socket
import struct
from typing import Any

from . import cbor, coap

_LOGGER = logging.getLogger(__name__)

MCAST_GROUP = "224.0.1.187"
MCAST_GROUPS_V6 = ("ff02::158", "ff03::158")  # OCF All CoAP Nodes: link-local, realm-local
COAP_PORT = 5683
DEFAULT_SECURE_PORT = 5684
GATHER_SECONDS = 4.0
REPEAT_AFTER = 1.0  # the second send of each request
MAX_TYPES = 8

WASHER_DRYER_HINTS = ("washer", "dryer", "oic.d.washer", "oic.d.dryer", "x.com.st.washer", "x.com.st.dryer")


class _Collector(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.answers: list[tuple[str, bytes]] = []

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.answers.append((_host(addr), data))

    def error_received(self, exc: Exception) -> None:
        _LOGGER.debug("Samsung discovery UDP error: %s", exc)


def _host(addr: Any) -> str:
    """The sender as a connectable host: a link-local IPv6 address keeps its interface
    (Python gives the scope as a separate number, a later connect needs it in the name)."""
    host = addr[0]
    if len(addr) >= 4 and addr[3] and "%" not in host:
        try:
            return f"{host}%{socket.if_indextoname(addr[3])}"
        except OSError:
            return f"{host}%{addr[3]}"
    return host


def _request() -> bytes:
    request = coap.Message(type=coap.NON, code=coap.GET, mid=1234, token=coap.new_token())
    request.add(coap.URI_PATH, "oic")
    request.add(coap.URI_PATH, "res")
    return request.encode()


def _v6_scopes() -> list[int]:
    """Every interface index but loopback, for the IPv6 link-local multicast."""
    with suppress(OSError):
        return [i for i, name in socket.if_nameindex() if not name.startswith("lo")]
    return []


async def discover(
    timeout: float = GATHER_SECONDS,
    *,
    group: str = MCAST_GROUP,
    port: int = COAP_PORT,
    v4_addresses: list[str] | None = None,
    v6_scopes: list[int] | None = None,
    groups_v6: tuple[str, ...] = MCAST_GROUPS_V6,
    diagnosis: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return [{host, port, hrefs, types, di}] for each washer/dryer that answered.

    v4_addresses: the house's own IPv4 addresses to send from, besides the default.
    v6_scopes: interface indexes for IPv6 (None: every interface; []: no IPv6).
    diagnosis: filled with counts of what answered (see summarize), never an address.
    """
    loop = asyncio.get_running_loop()
    payload = _request()
    errors: list[str] = []
    closers: list[asyncio.BaseTransport] = []
    senders: list[Callable[[], None]] = []
    collectors: list[tuple[int, _Collector]] = []

    # IPv4: the default interface, then every address of the house.
    try:
        sock4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock4.bind(("0.0.0.0", 0))
        t4, p4 = await loop.create_datagram_endpoint(_Collector, sock=sock4)
        closers.append(t4)
        collectors.append((4, p4))  # type: ignore[arg-type]

        def send4(sock: socket.socket = sock4) -> None:
            for iface in [None, *(v4_addresses or [])]:
                try:
                    if iface is not None:
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface))
                    sock.sendto(payload, (group, port))
                except OSError as err:
                    errors.append(f"v4 {type(err).__name__}")

        senders.append(send4)
    except OSError as err:
        errors.append(f"v4 {type(err).__name__}")

    # IPv6: OCF's mandatory transport, on every interface.
    scopes = _v6_scopes() if v6_scopes is None else v6_scopes
    if scopes and groups_v6 and socket.has_ipv6:
        try:
            sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 2)
            sock6.bind(("::", 0))
            t6, p6 = await loop.create_datagram_endpoint(_Collector, sock=sock6)
            closers.append(t6)
            collectors.append((6, p6))  # type: ignore[arg-type]

            def send6(sock: socket.socket = sock6) -> None:
                for scope in scopes:
                    for g6 in groups_v6:
                        try:
                            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, scope)
                            sock.sendto(payload, (g6, port, 0, scope))
                        except OSError as err:
                            errors.append(f"v6 {type(err).__name__}")

            senders.append(send6)
        except OSError as err:
            errors.append(f"v6 {type(err).__name__}")

    first = min(REPEAT_AFTER, timeout / 2)
    try:
        for send in senders:
            send()
        await asyncio.sleep(first)
        for send in senders:
            send()
        await asyncio.sleep(max(0.0, timeout - first))
    finally:
        for transport in closers:
            transport.close()

    answers = [(host, data, version) for version, col in collectors for host, data in col.answers]
    found, seen = parse(answers)
    if diagnosis is not None:
        diagnosis.clear()
        diagnosis.update(summarize(answers, seen, errors, 1 + len(v4_addresses or []), len(scopes)))
    return found


def parse(answers: list[tuple[str, bytes, int]]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Washers/dryers (one per device, IPv4 address preferred) and every OCF device that answered."""
    found: dict[str, dict[str, Any]] = {}
    seen: dict[str, dict[str, Any]] = {}
    for host, data, version in answers:
        with suppress(coap.CoapError, cbor.CborError, Exception):
            msg = coap.decode(data)
            if msg.klass != 2:
                continue
            payload = cbor.loads(msg.payload)
            di = _di(payload)
            key = di or host
            info = seen.setdefault(key, {"types": set(), "v": set()})
            info["types"].update(_types(payload))
            info["v"].add(version)
            device = _read_device(host, payload)
            if device is None:
                continue
            device["di"] = di
            old = found.get(key)
            if old is None or (":" in old["host"] and ":" not in host):
                found[key] = device
    return list(found.values()), seen


def summarize(answers: list[tuple[str, bytes, int]], seen: dict[str, dict[str, Any]], errors: list[str], v4_ifaces: int, v6_ifaces: int) -> dict[str, Any]:
    """The compact 'zoek' field: what the search heard, without any address."""
    device_types: set[str] = set()
    samsung = 0
    for info in seen.values():
        types = info["types"]
        device_types.update(t for t in types if t.lower().startswith("oic.d."))
        if any("samsung" in t.lower() or t.lower().startswith("x.com.st") for t in types):
            samsung += 1
    return {
        "v4": sum(1 for a in answers if a[2] == 4),
        "v6": sum(1 for a in answers if a[2] == 6),
        "ocf": len(seen),
        "sa": samsung,
        "dt": sorted(device_types)[:MAX_TYPES],
        "if": [v4_ifaces, v6_ifaces],
        "f": sorted(set(errors))[:4],
    }


def _items(payload: Any) -> list[dict[str, Any]]:
    items = payload if isinstance(payload, list) else [payload]
    return [i for i in items if isinstance(i, dict)]


def _links(item: dict[str, Any]) -> list[dict[str, Any]]:
    """The item itself and its links: an OCF 1.x answer is a list of links, an older one wraps them."""
    links = item.get("links")
    return [item, *(l for l in links if isinstance(l, dict))] if isinstance(links, list) else [item]


def _rts(link: dict[str, Any]) -> list[str]:
    rts = link.get("rt")
    return [rts] if isinstance(rts, str) else [r for r in (rts or []) if isinstance(r, str)]


def _di(payload: Any) -> str | None:
    for item in _items(payload):
        di = item.get("di") or item.get("anchor")
        if isinstance(di, str) and di:
            return di.removeprefix("ocf://")[:64]
    return None


def _types(payload: Any) -> set[str]:
    return {r[:60] for item in _items(payload) for link in _links(item) for r in _rts(link)}


def _read_device(host: str, payload: Any) -> dict[str, Any] | None:
    """A washer/dryer and its secure port from one /oic/res answer, or None."""
    hrefs: list[str] = []
    types: list[str] = []
    secure_port: int | None = None
    is_laundry = False
    for item in _items(payload):
        for link in _links(item):
            rts = _rts(link)
            text = " ".join(rts).lower()
            if any(h in text for h in WASHER_DRYER_HINTS):
                is_laundry = True
            if link.get("href"):
                hrefs.append(link["href"])
            types += rts
            secure_port = secure_port or _secure_port(link.get("eps"))
    if not is_laundry:
        return None
    return {"host": host, "port": secure_port or DEFAULT_SECURE_PORT, "hrefs": hrefs, "types": sorted(set(types))}


def _secure_port(eps: Any) -> int | None:
    """The DTLS port from a link's endpoint list: the port of a coaps:// endpoint."""
    if not isinstance(eps, list):
        return None
    for endpoint in eps:
        ep = endpoint.get("ep") if isinstance(endpoint, dict) else None
        if isinstance(ep, str) and ep.startswith("coaps://"):
            tail = ep.rsplit(":", 1)[-1]
            with suppress(ValueError):
                p = int(tail)
                if 0 < p < 65536:
                    return p
    return None


def join_multicast(sock: socket.socket, group: str = MCAST_GROUP, iface: str = "0.0.0.0") -> None:
    """Join the multicast group on a socket, so a test receiver on loopback can hear it."""
    mreq = struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton(iface))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)


def join_multicast_v6(sock: socket.socket, group: str, scope: int) -> None:
    """Join an IPv6 multicast group on one interface (for a test receiver)."""
    mreq = socket.inet_pton(socket.AF_INET6, group) + struct.pack("@I", scope)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
