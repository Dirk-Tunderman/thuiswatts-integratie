"""Herstel (DIR-2231): restart a stuck Supervisor from our integration, past the Supervisor's own API.

While the Supervisor hangs in `setup` its whole API refuses every call ("System is not ready with state: setup"), so
no restart, no update and no backup can go through it (Huis Joost, 18-12 to 21-12). Home Assistant Core runs
privileged with the host's D-Bus inside it, so our integration asks systemd itself to restart the Supervisor's unit.
Measured on the gate's HA OS (DIR-2218, P1 to P2c): `running` again after 5 to 8 s, 420 s for a Supervisor that ignores
its stop signal; Core and our connection stayed.

Only the Supervisor, never the host (a host restart with a hang that comes back cost the contact, P3c). One fixed
verb, no arguments, only on an admin's tap in our app, and checked here again whatever the server sends:

- Op afstand on; HA OS: the unit is looked up on the system (haos-supervisor.service, earlier hassos-supervisor.service);
- not while a restart of ours runs, not while the unit starts or stops, at most HERSTEL_MAX_PER_UUR per hour;
- never within HERSTEL_RUST s of the unit's last start, read from systemd itself: so also after a restart of Core
  nothing can restart it in a loop (systemd stops the unit after its 6th start within minutes, P1);
- the unit is always reset first (`ResetFailedUnit`): a unit systemd gave up on starts only after it, and an active
  unit near systemd's start limit would otherwise be stopped and left off by the restart;
- D-Bus "accepted" is no success: done is a new start of the unit and the Supervisor's API saying running.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.hassio import is_hassio

from .bijwerken import SUPERVISOR_TIMEOUT, find_addon

_LOGGER = logging.getLogger(__name__)

COMMAND_HERSTEL = "herstel"
HERSTEL_ACTIES = frozenset({"supervisor"})  # the only verb; a host restart is deliberately not here
UNIT_NAMEN = ("haos-supervisor.service", "hassos-supervisor.service")  # HA OS; a Supervised install is refused
HERSTEL_MAX_PER_UUR = 3  # a choice (Dirk 21-12: "niet vaker dan een paar keer per uur")
HERSTEL_RUST = 300  # seconds after the unit's last start in which no restart is begun (startup marker: 2 min)
HERSTEL_WACHT = 480  # seconds to wait for running: a Supervisor that ignores SIGTERM took 420 s (P2c)
HERSTEL_KIJK = 2  # seconds between two looks while waiting
FAILED_KEER = 3  # looks in a row at `failed` after which systemd will not start it again by itself

SYSTEMD = ("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")
PROPS = "org.freedesktop.DBus.Properties"
UNIT_IF = "org.freedesktop.systemd1.Unit"
SERVICE_IF = "org.freedesktop.systemd1.Service"
BEZIG_STATES = frozenset({"activating", "deactivating", "reloading"})


class DbusFout(Exception):
    """D-Bus answered with an error, or could not be reached."""


async def _bus() -> Any:
    from dbus_fast import BusType  # noqa: PLC0415 - HA brings dbus_fast; imported only when used
    from dbus_fast.aio import MessageBus  # noqa: PLC0415

    return await MessageBus(bus_type=BusType.SYSTEM).connect()


async def _roep(bus: Any, doel: tuple[str, str, str], lid: str, signatuur: str = "", body: list | None = None) -> list:
    from dbus_fast import Message, MessageType  # noqa: PLC0415

    r = await bus.call(Message(destination=doel[0], path=doel[1], interface=doel[2], member=lid,
                               signature=signatuur, body=body or []))
    if r.message_type == MessageType.ERROR:
        raise DbusFout(f"{lid}: {r.error_name}")
    return r.body


async def unit_naam(bus: Any) -> str | None:
    """The Supervisor's systemd unit on this host, looked up (never assumed); None when it is not exactly one of ours."""
    body = await _roep(bus, SYSTEMD, "ListUnitsByPatterns", "asas", [[], ["*supervisor*.service"]])
    namen = [u[0] for u in body[0] if u[0] in UNIT_NAMEN]
    return namen[0] if len(namen) == 1 else None


async def _prop(bus: Any, pad: str, interface: str, naam: str) -> Any:
    body = await _roep(bus, (SYSTEMD[0], pad, PROPS), "Get", "ss", [interface, naam])
    return getattr(body[0], "value", body[0])


async def unit_stand(bus: Any, naam: str) -> dict[str, Any]:
    """ActiveState, SubState, Result and the moment of its last start (s since the epoch, 0 when never) of the unit."""
    pad = (await _roep(bus, SYSTEMD, "LoadUnit", "s", [naam]))[0]
    return {
        "active": str(await _prop(bus, pad, UNIT_IF, "ActiveState")),
        "sub": str(await _prop(bus, pad, UNIT_IF, "SubState")),
        "result": str(await _prop(bus, pad, SERVICE_IF, "Result")),
        "start": int(await _prop(bus, pad, UNIT_IF, "ActiveEnterTimestamp")) / 1_000_000,
    }


NIET_KLAAR = re.compile(r"not ready with state:\s*(\w+)", re.I)


async def api_stand(hass: HomeAssistant) -> str:
    """What the Supervisor's API says of itself: running, startup, setup (it refuses then, with its state), or weg."""
    from homeassistant.components.hassio import get_supervisor_client  # noqa: PLC0415 - only with a Supervisor

    try:
        async with asyncio.timeout(SUPERVISOR_TIMEOUT):
            info = await get_supervisor_client(hass).info()
        return str(getattr(info.state, "value", info.state))
    except Exception as err:  # noqa: BLE001 - the refusal names the state it hangs in; else HA does not reach it
        m = NIET_KLAAR.search(str(err))
        return m.group(1).lower() if m else "weg"


def _kort(u: dict[str, Any] | None, api: str) -> dict[str, Any]:
    """The state as it goes to our server: only words, never an address."""
    return {"api": api, "unit": f"{u['active']}/{u['sub']}" if u else "?"}


class Herstel:
    """One per Home Assistant (hass.data): the tries of the last hour and the one that runs survive an entry reload."""

    def __init__(self) -> None:
        self.pogingen: list[float] = []  # time.monotonic() of each restart begun
        self.bezig = False

    def _uur(self, nu: float) -> list[float]:
        self.pogingen = [t for t in self.pogingen if nu - t < 3600]
        return self.pogingen

    async def weigering(self, hass: HomeAssistant, actie: Any, remote_enabled: bool) -> tuple[str | None, Any, str | None]:
        """(reason, bus, unit): a short reason when nothing may begin (the bus closed then), else None with bus and unit."""
        if actie not in HERSTEL_ACTIES:
            return "onbekende actie", None, None
        if not remote_enabled:
            return "op afstand uit", None, None
        if not is_hassio(hass):
            return "geen HA OS", None, None
        if self.bezig:
            return "al bezig", None, None
        if len(self._uur(time.monotonic())) >= HERSTEL_MAX_PER_UUR:
            return f"al {HERSTEL_MAX_PER_UUR} keer dit uur", None, None
        try:
            bus = await _bus()
        except Exception as err:  # noqa: BLE001 - no system bus: not HA OS, or Core is not privileged
            _LOGGER.warning("Thuiswatts herstel: no D-Bus (%s)", type(err).__name__)
            return "geen D-Bus", None, None
        try:
            naam = await unit_naam(bus)
            if naam is None:
                bus.disconnect()
                return "geen HA OS", None, None
            u = await unit_stand(bus, naam)
        except Exception as err:  # noqa: BLE001
            bus.disconnect()
            _LOGGER.warning("Thuiswatts herstel: systemd did not answer (%s)", err)
            return "systemd antwoordt niet", None, None
        if u["active"] in BEZIG_STATES:
            bus.disconnect()
            return "start of stopt al", None, None
        if u["start"] and time.time() - u["start"] < HERSTEL_RUST:
            bus.disconnect()
            return f"net gestart ({round(time.time() - u['start'])} s)", None, None
        return None, bus, naam

    async def voor(self, hass: HomeAssistant, bus: Any, naam: str) -> dict[str, Any]:
        """The state before, for the answer: the API and the unit."""
        return _kort(await unit_stand(bus, naam), await api_stand(hass))

    async def voer_uit(self, hass: HomeAssistant, bus: Any, naam: str) -> dict[str, Any]:
        """Restart the unit and wait for a new start and running; the outcome for the report. Closes the bus."""
        self.bezig = True
        self.pogingen.append(time.monotonic())
        begin = time.monotonic()
        try:
            v = await unit_stand(bus, naam)
            # Always reset first, also an active unit: it also clears systemd's start counter (5 starts in 30 min).
            # Past that limit a RestartUnit STOPS the Supervisor and then refuses to start it (gate HA 21-12 17:37,
            # "start-limit-hit"): a tap would leave it off. Our own limits (3 an hour, 5 min rest) stay the guard.
            await _roep(bus, SYSTEMD, "ResetFailedUnit", "s", [naam])
            _LOGGER.warning("Thuiswatts herstel: restarting %s (was %s/%s) on our server's command", naam, v["active"], v["sub"])
            await _roep(bus, SYSTEMD, "RestartUnit", "ss", [naam, "replace"])
            u, api, failed = v, "?", 0
            while time.monotonic() - begin < HERSTEL_WACHT:
                await asyncio.sleep(HERSTEL_KIJK)
                try:
                    u = await unit_stand(bus, naam)
                except Exception as err:  # noqa: BLE001 - one look missed; the next one counts
                    _LOGGER.debug("Thuiswatts herstel: look failed (%s)", err)
                    continue
                failed = failed + 1 if u["active"] == "failed" else 0
                if failed >= FAILED_KEER:
                    return self._uit("mislukt", begin, u, await api_stand(hass), f"unit {u['result']}")
                if u["active"] == "active" and u["start"] > v["start"]:
                    api = await api_stand(hass)
                    if api == "running":
                        return self._uit("klaar", begin, u, api, None, await _bijwerken_kan(hass))
            return self._uit("mislukt", begin, u, await api_stand(hass), f"na {HERSTEL_WACHT} s niet running")
        except Exception as err:  # noqa: BLE001 - never kill the loop; told to our server
            _LOGGER.warning("Thuiswatts herstel failed: %s", err)
            return {"staat": "mislukt", "s": round(time.monotonic() - begin), "fout": str(err)[:200] or type(err).__name__}
        finally:
            self.bezig = False
            bus.disconnect()

    @staticmethod
    def _uit(staat: str, begin: float, u: dict[str, Any], api: str, fout: str | None, bijwerken: str | None = None) -> dict[str, Any]:
        uit: dict[str, Any] = {"staat": staat, "s": round(time.monotonic() - begin), "na": _kort(u, api)}
        if fout:
            uit["fout"] = fout
        if bijwerken:
            uit["bijwerken"] = bijwerken
        return uit


async def _bijwerken_kan(hass: HomeAssistant) -> str:
    """Could an update begin now: "ja" (the Supervisor answers and lists our add-on), "geen add-on", or "nee"."""
    try:
        async with asyncio.timeout(SUPERVISOR_TIMEOUT * 2):
            slug = await find_addon(hass)
    except Exception:  # noqa: BLE001 - the Supervisor's API still refuses
        return "nee"
    return "ja" if slug else "geen add-on"


def herstel_van(hass: HomeAssistant, domain: str) -> Herstel:
    """The one Herstel of this Home Assistant."""
    return hass.data.setdefault(f"{domain}_herstel", Herstel())
