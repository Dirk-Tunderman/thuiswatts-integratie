"""Keep the house's Samsung appliances in view, over the local network.

Our own code (P8). A background job on the connection finds the appliances two ways
(no IP from the resident, P2/P7) and reads each one, keeping a small snapshot that
build_report sends as the "samsung" field:

  - OCF multicast (DIR-2075);
  - per IP, the localthings way (DIR-2206): over the IPs HA already knows (its own
    subnets, bounded) it sweeps the localthings port range with a cheap liveness probe,
    then reads the live ones over DTLS — this finds an appliance that stays silent on
    multicast but answers on its own address.

DIR-2206 reads every Samsung household appliance localthings knows (washer, dryer, airco,
fridge, oven, dishwasher and more), not just laundry, and never sends a command. The
read is view-only. control() (DIR-2075) stays but is not part of this ticket's scope.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
import ipaddress
import logging
import re
import time
from collections.abc import Callable
from typing import Any

from homeassistant.core import HomeAssistant

from . import discovery, dtls
from .certificate import Identity
from .client import ACTIONS, SamsungClient, SamsungError

_LOGGER = logging.getLogger(__name__)

REFRESH_SECONDS = 60  # between full reads of the appliances
CONNECT_TIMEOUT = 50  # a whole read of one appliance: the handshake (dtls.HANDSHAKE_TIMEOUT, 35 s) plus the reads (DIR-2207, was 20)
MAX_MACHINES = 32  # appliances in one report (each one read; this only bounds the report)
READ_CONCURRENCY = 8  # appliances read at the same time in one round
MAX_SUBNET_HOSTS = 256  # a /24's worth per adapter; a wider subnet is clipped to this
ARP_TABLE = "/proc/net/arp"  # HA OS runs core on the host network, so this is the house's table
_NOT_SAFE = re.compile(r"[^\w .:/+()-]")


def arp_macs(path: str = ARP_TABLE) -> dict[str, str]:
    """IPv4 address -> MAC from the kernel's ARP table; empty when there is none to read."""
    out: dict[str, str] = {}
    try:
        with open(path, encoding="ascii", errors="ignore") as table:
            next(table, None)  # the header line
            for line in table:
                parts = line.split()
                if len(parts) >= 4 and re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", parts[3]) and parts[3] != "00:00:00:00:00:00":
                    out[parts[0]] = parts[3].lower()
    except OSError:
        pass
    return out


def maker_of(mac: str | None, lookup: Callable[[str], str | None] | None) -> str | None:
    """The maker's name for a MAC (DIR-2207), never the MAC itself.

    A locally administered MAC (a phone's or a tv's private address) names no maker:
    'willekeurig'. Without the OUI table (outside HA) only that much is known.
    """
    if not mac:
        return None
    try:
        first = int(mac[:2], 16)
    except ValueError:
        return None
    if first & 0x02:
        return "willekeurig"
    name = None
    if lookup is not None:
        with suppress(Exception):
            name = lookup(mac)
    return (_NOT_SAFE.sub("", name).strip()[:40] or None) if name else None


class SamsungManager:
    """Finds, reads and (on request, DIR-2075) controls the house's Samsung appliances."""

    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self._identity = Identity(hass)
        self._loaded = False
        self._snapshot: dict[str, Any] = {"gezocht": None, "machines": []}
        self._addr: dict[str, tuple[str, int]] = {}  # appliance id -> (host, port)
        self._lock = asyncio.Lock()
        self._per_addr: dict[tuple[str, int], asyncio.Lock] = {}  # one session per appliance at a time
        self._enabled = True
        self._vendor: Callable[[str], str | None] | None = None  # HA's own OUI table, once loaded
        self.extra_ips: list[str] = []  # addresses to probe besides the subnets (tests, future)
        self.probe_ports: tuple[int, ...] = discovery.PROBE_PORTS

    def set_enabled(self, enabled: bool) -> None:
        """Mirror the resident's off-switch: no network while remote control is off."""
        self._enabled = enabled

    def report(self) -> dict[str, Any] | None:
        """The 'samsung' field for build_report, or None when nothing has been looked for yet."""
        if self._snapshot.get("gezocht") is None:
            return None
        return self._snapshot

    async def async_run(self) -> None:
        """Refresh forever; one failure only waits and tries again. Cancelled on unload."""
        while True:
            if self._enabled:
                with suppress(Exception):
                    await self.async_refresh()
            await asyncio.sleep(REFRESH_SECONDS)

    async def async_refresh(self) -> None:
        """Find the appliances (multicast + per IP) and read each one into the snapshot."""
        if not self._loaded:
            await self._identity.async_load()
            self._loaded = True
        async with self._lock:
            v4, v6 = await self._interfaces()
            diagnosis: dict[str, Any] = {}
            try:
                devices = await discovery.discover(v4_addresses=v4, v6_scopes=v6, diagnosis=diagnosis)
            except Exception as err:  # noqa: BLE001 - no machines rather than a crash
                _LOGGER.debug("Samsung multicast discovery failed (%s)", type(err).__name__)
                devices = []
                diagnosis = {"f": [type(err).__name__[:30]]}

            # Per IP (DIR-2206): the addresses HA knows, swept cheaply, then read over DTLS.
            by_addr: dict[tuple[str, int], str | None] = {(d["host"], d["port"]): d.get("di") for d in devices}
            per_ip = {"hosts": 0, "live": 0, "found": 0}
            try:
                live = await self._per_ip_candidates()
                per_ip["hosts"] = self._last_host_count
                per_ip["live"] = len(live)
                for host, port in live:
                    by_addr.setdefault((host, port), None)  # read below; multicast wins a dup di
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("Samsung per-IP sweep failed (%s)", type(err).__name__)

            # Every candidate is read (DIR-2207: a fixed first 16 left Joost's machines unread),
            # READ_CONCURRENCY at a time; since the sweep only passes ports that answered a
            # ClientHello, these are real DTLS servers, so a round stays short.
            sem = asyncio.Semaphore(READ_CONCURRENCY)

            async def read(addr: tuple[str, int]) -> dict[str, Any]:
                async with sem:
                    return await self._read_one(*addr)

            addrs = list(by_addr)
            entries = await asyncio.gather(*(read(a) for a in addrs))
            # Which device answered (DIR-2207): the port and the maker's name from the MAC,
            # never an address; after the reads, so the ARP table has every one of them.
            macs = await asyncio.get_running_loop().run_in_executor(None, arp_macs)
            lookup = await self._vendor_lookup()
            for (host, port), entry in zip(addrs, entries):
                entry["p"] = port
                entry["fb"] = maker_of(macs.get(host), lookup)
            machines: list[dict[str, Any]] = []
            self._addr = {}
            seen_di: set[str] = set()
            for (host, port), entry in zip(addrs, entries):
                if len(machines) >= MAX_MACHINES:
                    break
                di = entry.get("di")
                if di and di in seen_di:
                    continue  # the same appliance found by both routes
                if di:
                    seen_di.add(di)
                    self._addr[di] = (host, port)
                if entry.get("s") == "gekoppeld" and (host, port) not in {(d["host"], d["port"]) for d in devices}:
                    per_ip["found"] += 1
                machines.append(entry)
            zoek = {**diagnosis, "ip": {"n": per_ip["hosts"], "al": per_ip["live"], "ig": per_ip["found"]}}
            self._snapshot = {"gezocht": _now(), "machines": machines, "zoek": zoek}

    async def _interfaces(self) -> tuple[list[str] | None, list[int] | None]:
        """The IPv4 addresses and IPv6 interface indexes HA itself uses (its network settings).
        None means: let discovery use the default interface (IPv4) or every interface (IPv6)."""
        adapters = await self._adapters()
        if adapters is None:
            return None, None
        enabled = [a for a in adapters if a.get("enabled")]
        v4 = [ip["address"] for a in enabled for ip in a.get("ipv4") or [] if ip.get("address")]
        v6 = [a["index"] for a in enabled if a.get("index") and a.get("ipv6")]
        return v4 or None, v6 or None

    async def _adapters(self) -> list[dict[str, Any]] | None:
        try:
            from homeassistant.components import network  # noqa: PLC0415 - only inside HA

            return await network.async_get_adapters(self.hass)
        except Exception:  # noqa: BLE001
            return None

    async def _per_ip_candidates(self) -> list[tuple[str, int]]:
        """The IPs HA knows (its own subnets + any extra), swept for a live localthings port."""
        hosts = list(self.extra_ips)
        hosts += self._subnet_hosts(await self._adapters())
        self._last_host_count = len(dict.fromkeys(hosts))
        if not hosts:
            return []
        # our own ClientHello: the appliance sees the same first flight as a real read
        hello = dtls.client_hello(self._identity.context())
        return await discovery.sweep(hosts, ports=self.probe_ports, hello=hello)

    _last_host_count = 0

    def _subnet_hosts(self, adapters: list[dict[str, Any]] | None) -> list[str]:
        """Every usable IPv4 host in HA's own subnets, clipped per adapter so a wide subnet
        does not become a huge scan. HA's own address and the network/broadcast are left out."""
        out: list[str] = []
        for a in adapters or []:
            if not a.get("enabled"):
                continue
            for ip in a.get("ipv4") or []:
                addr, prefix = ip.get("address"), ip.get("network_prefix")
                if not addr or prefix is None:
                    continue
                with suppress(ValueError):
                    net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
                    if not isinstance(net, ipaddress.IPv4Network):
                        continue
                    own = ipaddress.ip_address(addr)
                    count = 0
                    for h in net.hosts():
                        if h == own:
                            continue
                        out.append(str(h))
                        count += 1
                        if count >= MAX_SUBNET_HOSTS:
                            break
        return out

    async def _vendor_lookup(self) -> Callable[[str], str | None] | None:
        """HA's own OUI table (aiooui ships with HA; nothing installed, P8), or None outside HA."""
        if self._vendor is None:
            try:
                import aiooui  # noqa: PLC0415 - only inside HA

                await aiooui.async_load()
                self._vendor = aiooui.get_vendor
            except Exception as err:  # noqa: BLE001 - no maker names rather than no report
                _LOGGER.debug("Samsung: no OUI table (%s)", type(err).__name__)
                return None
        return self._vendor

    async def _read_one(self, host: str, port: int) -> dict[str, Any]:
        """Read one appliance; a refusal or no answer becomes a status, never an exception.

        A device that sends a handshake-failure alert to our pinned cipher is tried once more
        with OpenSSL's default list and the same certificate (DIR-2207): 'pr' says what that
        showed. cipher = it took another cipher (read now); weigert_ook = it refused again,
        so it is our certificate or the device wants something we do not offer (PSK).
        """
        async with self._turn((host, port)):
            entry = await self._try_read(host, port, pin_cipher=True)
            retry = None
            if entry.get("_alert") and entry.get("r") == "handshake_failure":
                retry = await self._try_read(host, port, pin_cipher=False)
        if entry.pop("_alert", False) and retry is not None:
            retry.pop("_alert", None)
            if retry.get("di"):
                entry = {**retry, "pr": "cipher"}
            else:
                entry["pr"] = "weigert_ook" if retry.get("r") == "handshake_failure" else str(retry.get("r") or "onbekend")[:20]
        return entry

    async def _try_read(self, host: str, port: int, *, pin_cipher: bool) -> dict[str, Any]:
        client = SamsungClient(host, port, lambda: self._identity.context(pin_cipher=pin_cipher))
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                await client.connect()
                data = await client.read()
            return _wire(data, client.device_type)
        except SamsungError as err:
            return {"s": _status_for(err.reason), "r": err.reason[:40], "k": client.device_type,
                    "ol": dtls.openssl_text(err.detail), "_alert": dtls.device_alert(err.detail), **_trace(client)}
        except (TimeoutError, OSError) as err:
            return {"s": "onbereikbaar", "r": type(err).__name__, "k": client.device_type, **_trace(client)}
        finally:
            client.close()

    async def control(self, machine_id: str, action: str) -> dict[str, Any]:
        """Start, pause or stop one appliance (DIR-2075). The caller has checked the allowlist."""
        if action not in ACTIONS:
            raise SamsungError("geweigerd", f"action {action!r}")
        addr = self._addr.get(machine_id)
        if addr is None:
            raise SamsungError("niet_gevonden", "machine not found")
        client = SamsungClient(addr[0], addr[1], self._identity.context)
        try:
            async with self._turn(addr), asyncio.timeout(CONNECT_TIMEOUT):
                await client.connect()
                return await client.control(action)
        except (TimeoutError, OSError) as err:
            raise SamsungError("geen_antwoord", type(err).__name__) from err
        finally:
            client.close()

    def _turn(self, addr: tuple[str, int]) -> asyncio.Lock:
        """The one-at-a-time lock of an appliance: a command never opens a second session
        beside the round that is reading it."""
        return self._per_addr.setdefault(addr, asyncio.Lock())


def _wire(data: dict[str, Any], kind: str | None) -> dict[str, Any]:
    """The compact per-appliance shape the server's leesSamsung reads."""
    return {
        "di": data.get("di"),
        "s": data.get("status") or "onbereikbaar",
        "r": data.get("reden"),
        "m": data.get("model"),
        "mn": data.get("mn"),
        "k": kind or data.get("kind"),
        "n": data.get("naam"),
        "aan": data.get("aan") if isinstance(data.get("aan"), bool) else None,
        "dr": bool(data.get("draait")),
        "pa": bool(data.get("gepauzeerd")),
        "kl": bool(data.get("klaar")),
        "fa": data.get("fase"),
        "rm": data.get("resterend_min"),
        "vg": data.get("voortgang"),
        "af": data.get("afstand"),
        "w": data.get("watt"),
        "wh": data.get("wh"),
        "br": data.get("bron"),
    }


_STEP_SAFE = re.compile(r"[^\w/.-]")


def _trace(client: SamsungClient) -> dict[str, Any]:
    """Where a failed read stopped (DIR-2207), in short report fields: st (handdruk or the CoAP
    path), lb (the device's last DTLS message), ts (OpenSSL's state), pi/pu (datagrams in/out),
    hd (handshake seconds, only when it finished), cn/co (how many CoAP messages the device sent,
    and the last ones: t type, c code, k an answer to our request, l length, b block). Never an address."""
    t = client.trace()
    if not t:
        return {}
    out: dict[str, Any] = {
        "st": _STEP_SAFE.sub("", str(t.get("st") or ""))[:30] or None,
        "lb": t.get("lb"),
        "ts": t.get("ts"),
        "pi": int(t.get("pi") or 0),
        "pu": int(t.get("pu") or 0),
    }
    if isinstance(t.get("hd"), (int, float)):
        out["hd"] = t["hd"]
    if t.get("cn"):
        out["cn"], out["co"] = t["cn"], t["co"]
    return out


def _status_for(reason: str) -> str:
    """A handshake alert about our certificate means the appliance refuses us; map a few words."""
    if reason in ("unknown_ca", "bad_certificate", "certificate_unknown", "unsupported_certificate", "handshake_failure", "access_denied"):
        return "weigert"
    if reason in ("protocol_version", "no_shared_cipher"):
        return "oud_model"
    if reason in ("timeout", "closed"):
        return "onbereikbaar"
    return "onbereikbaar"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
