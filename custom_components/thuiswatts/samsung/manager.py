"""Keep the house's Samsung washers and dryers in view, over the local network.

Our own code (P8). A background job on the connection discovers the machines
(no IP from the resident), reads each one, and keeps a small snapshot that
build_report sends as the "samsung" field. It also runs one kind of command:
start, pause or stop through the machine's own operating state (start and pause
only while Smart Control is on), or power on/off only where the machine itself
allows remote power (DIR-2075-13), after the server's allowlist. Reading never
changes the machine; these are the only writes, each on the resident's tap.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
import logging
import time
from typing import Any

from homeassistant.core import HomeAssistant

from . import discovery
from .certificate import Identity
from .client import ACTIONS, SamsungClient, SamsungError
from .oui import SAMSUNG_OUI

_LOGGER = logging.getLogger(__name__)

REFRESH_SECONDS = 60  # between full reads of the machines
CONNECT_TIMEOUT = 20  # a whole read of one machine
MAX_MACHINES = 8
SEEN_SECONDS = 24 * 3600  # how long a machine seen before stays in the report while it is silent


class SamsungManager:
    """Discovers, reads and (on request) controls the house's Samsung laundry."""

    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self._identity = Identity(hass)
        self._loaded = False
        self._snapshot: dict[str, Any] = {"gezocht": None, "machines": []}
        self._addr: dict[str, tuple[str, int]] = {}  # machine id -> (host, port)
        self._lock = asyncio.Lock()
        self._enabled = True
        self._seen: dict[str, tuple[float, dict[str, Any]]] = {}  # machine id -> (when, last known name/kind)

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
        """Discover the machines and read each one into the snapshot."""
        if not self._loaded:
            await self._identity.async_load()
            self._loaded = True
        async with self._lock:
            v4, v6 = await self._interfaces()
            known, direct = self._samsung_hosts()
            diagnosis: dict[str, Any] = {}
            try:
                devices = await discovery.discover(
                    v4_addresses=v4, v6_scopes=v6, diagnosis=diagnosis, unicast=direct, known=known
                )
            except Exception as err:  # noqa: BLE001 - no machines rather than a crash
                _LOGGER.debug("Samsung discovery failed (%s)", type(err).__name__)
                devices = []
                diagnosis = {"f": [type(err).__name__[:30]]}
            machines: list[dict[str, Any]] = []
            self._addr = {}
            for device in devices[:MAX_MACHINES]:
                entry = await self._read_one(device["host"], device["port"])
                machines.append(entry)
                if entry.get("di"):
                    self._addr[entry["di"]] = (device["host"], device["port"])
            machines += self._remembered(machines)
            self._snapshot = {"gezocht": _now(), "machines": machines, "zoek": diagnosis}

    def _remembered(self, machines: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """A machine seen before that does not answer now (DIR-2075-13): a Samsung washer that is switched off
        goes silent on the network within minutes (localthings README), so it stays in the report as
        onbereikbaar for a day instead of vanishing from the app. Never more than MAX_MACHINES."""
        now = time.monotonic()
        for entry in machines:
            if entry.get("di") and entry.get("s") == "gekoppeld":
                self._seen[entry["di"]] = (now, {k: entry.get(k) for k in ("di", "k", "n", "m", "au")})
        here = {e.get("di") for e in machines}
        out = []
        for di, (when, last) in list(self._seen.items()):
            if now - when > SEEN_SECONDS:
                del self._seen[di]
            elif di not in here and len(machines) + len(out) < MAX_MACHINES:
                out.append({**last, "s": "onbereikbaar", "r": "stil", "aa": None})
        return out

    def _samsung_hosts(self) -> tuple[int, list[str]]:
        """How many hosts HA's own DHCP list knows, and the addresses of the Samsung ones among them
        (DIR-2075-12). HA fills that list itself (DHCP watcher, network scan, device trackers); a house
        without the dhcp integration simply has none, and multicast still searches."""
        try:
            from homeassistant.components import dhcp  # noqa: PLC0415 - only inside HA

            infos = dhcp.async_discovered_service_info(self.hass)
        except Exception:  # noqa: BLE001 - no list rather than no search
            return 0, []
        entries = [(i.macaddress, i.ip, i.hostname) for i in infos]
        return len(entries), discovery.samsung_hosts(entries, SAMSUNG_OUI)

    async def _interfaces(self) -> tuple[list[str] | None, list[int] | None]:
        """The IPv4 addresses and IPv6 interface indexes HA itself uses (its network settings).
        None means: let discovery use the default interface (IPv4) or every interface (IPv6)."""
        try:
            from homeassistant.components import network  # noqa: PLC0415 - only inside HA

            adapters = await network.async_get_adapters(self.hass)
        except Exception:  # noqa: BLE001 - the defaults still search
            return None, None
        enabled = [a for a in adapters if a.get("enabled")]
        v4 = [ip["address"] for a in enabled for ip in a.get("ipv4") or [] if ip.get("address")]
        v6 = [a["index"] for a in enabled if a.get("index") and a.get("ipv6")]
        return v4 or None, v6 or None

    async def _read_one(self, host: str, port: int) -> dict[str, Any]:
        """Read one machine; a refusal or no answer becomes a status, never an exception."""
        client = SamsungClient(host, port, self._identity.context)
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                await client.connect()
                data = await client.read()
            return _wire(data, client.device_type)
        except SamsungError as err:
            return {"s": _status_for(err.reason), "r": err.reason[:40], "k": client.device_type}
        except (TimeoutError, OSError) as err:
            return {"s": "onbereikbaar", "r": type(err).__name__, "k": client.device_type}
        finally:
            client.close()

    async def control(self, machine_id: str, action: str) -> dict[str, Any]:
        """Start, pause, stop, or power on/off one machine. The caller has checked the allowlist already."""
        if action not in ACTIONS:
            raise SamsungError("geweigerd", f"action {action!r}")
        addr = self._addr.get(machine_id)
        if addr is None:
            raise SamsungError("onbereikbaar", "machine not found")
        client = SamsungClient(addr[0], addr[1], self._identity.context)
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                await client.connect()
                return await client.control(action)
        finally:
            client.close()


def _wire(data: dict[str, Any], kind: str | None) -> dict[str, Any]:
    """The compact per-machine shape the server's leesSamsung reads."""
    return {
        "di": data.get("di"),
        "s": data.get("status") or "onbereikbaar",
        "r": data.get("reden"),
        "m": data.get("model"),
        "k": kind,
        "p": None,
        "n": data.get("naam"),
        "dr": bool(data.get("draait")),
        "pa": bool(data.get("gepauzeerd")),
        "kl": bool(data.get("klaar")),
        "fa": data.get("fase"),
        "rm": data.get("resterend_min"),
        "vg": data.get("voortgang"),
        "af": data.get("afstand"),
        # since 0.3.7 (DIR-2075-13): Samsung's own state word, power and whether the model allows remote
        # power, the programme, power now (W) and in total (Wh), active fault codes, kids lock
        "st": data.get("staat"),
        "aa": data.get("aan"),
        "au": bool(data.get("aan_uit")),
        "pr": data.get("programma"),
        "w": data.get("watt"),
        "wh": data.get("wh"),
        "er": data.get("storing") or [],
        "ks": data.get("kinderslot"),
    }


def _status_for(reason: str) -> str:
    """A handshake alert about our certificate means the machine refuses us; map a few words."""
    if reason in ("unknown_ca", "bad_certificate", "certificate_unknown", "unsupported_certificate", "handshake_failure", "access_denied"):
        return "weigert"
    if reason in ("protocol_version", "no_shared_cipher"):
        return "oud_model"
    if reason in ("timeout", "closed"):
        return "onbereikbaar"
    return "onbereikbaar"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
