"""Find Samsung washing machines and dryers on the house's own network.

Our own code (P8). OCF's own way: one CoAP multicast GET for /oic/res to the
"All CoAP Nodes" group (224.0.1.187:5683). Every OCF device answers from its own
address with its resource list; a secure device lists its coaps endpoint (the DTLS
port) in each link's "eps". We keep the washers and dryers, with the address and
the secure port we read from the device itself — so the resident never types an IP
(P2, P7). Nothing is written; this only listens for who is there.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
import logging
import socket
import struct
from typing import Any

from . import cbor, coap

_LOGGER = logging.getLogger(__name__)

MCAST_GROUP = "224.0.1.187"
COAP_PORT = 5683
DEFAULT_SECURE_PORT = 5684
GATHER_SECONDS = 4.0

WASHER_DRYER_HINTS = ("washer", "dryer", "oic.d.washer", "oic.d.dryer", "x.com.st.washer", "x.com.st.dryer")


class _Collector(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.answers: list[tuple[str, bytes]] = []

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.answers.append((addr[0], data))

    def error_received(self, exc: Exception) -> None:
        _LOGGER.debug("Samsung discovery UDP error: %s", exc)


async def discover(timeout: float = GATHER_SECONDS, *, group: str = MCAST_GROUP, port: int = COAP_PORT) -> list[dict[str, Any]]:
    """Return [{host, port, hrefs, types}] for each washer/dryer that answered the multicast."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.bind(("0.0.0.0", 0))
    transport, protocol = await loop.create_datagram_endpoint(_Collector, sock=sock)
    collector: _Collector = protocol  # type: ignore[assignment]
    try:
        request = coap.Message(type=coap.NON, code=coap.GET, mid=1234, token=coap.new_token())
        request.add(coap.URI_PATH, "oic")
        request.add(coap.URI_PATH, "res")
        transport.sendto(request.encode(), (group, port))
        await asyncio.sleep(timeout)
    finally:
        transport.close()

    found: dict[str, dict[str, Any]] = {}
    for host, data in collector.answers:
        with suppress(coap.CoapError, cbor.CborError, Exception):
            msg = coap.decode(data)
            if msg.klass != 2:
                continue
            device = _read_device(host, cbor.loads(msg.payload))
            if device is not None:
                found[f"{device['host']}:{device['port']}"] = device
    return list(found.values())


def _read_device(host: str, payload: Any) -> dict[str, Any] | None:
    """A washer/dryer and its secure port from one /oic/res answer, or None."""
    items = payload if isinstance(payload, list) else [payload]
    hrefs: list[str] = []
    types: list[str] = []
    secure_port: int | None = None
    is_laundry = False
    for item in items:
        if not isinstance(item, dict):
            continue
        links = item.get("links") if isinstance(item.get("links"), list) else [item]
        for link in links:
            if not isinstance(link, dict):
                continue
            rts = link.get("rt")
            rts = [rts] if isinstance(rts, str) else [r for r in (rts or []) if isinstance(r, str)]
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
