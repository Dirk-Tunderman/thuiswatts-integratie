"""Bijwerken (DIR-2067-2): update this integration with one tap in the Thuiswatts app.

Only on a member's tap in the app; the server sends the command "bijwerken" and
nothing else ever does. Through Home Assistant's own add-on manager (the one
Z-Wave JS and Matter use): the store is reloaded, our add-on is updated with a
backup of the add-on first, and started. The add-on then backs up the
configuration, puts the new integration in place and restarts Home Assistant.

Without the Supervisor (HA Container or Core) or without our add-on (installed
via HACS) there is nothing to update here: the command is refused.
"""

from __future__ import annotations

import asyncio
import logging

from homeassistant.core import CoreState, HomeAssistant
from homeassistant.helpers.hassio import is_hassio

_LOGGER = logging.getLogger(__name__)

ADDON_SUFFIX = "_thuiswatts_installatie"  # the slug is <sha1 of the repository URL, 8>_thuiswatts_installatie
ADDON_NAME = "Thuiswatts installatie"


SUPERVISOR_TIMEOUT = 5  # seconds for the Supervisor to say its state; past it, it counts as unreachable


async def supervisor_state(hass: HomeAssistant) -> str:
    """The Supervisor's own state (DIR-2190): running, startup, setup, ...; "weg" when HA does not reach it; "geen" without one.

    From the Supervisor's GET /info (aiohasupervisor RootInfo.state). On 21-12 Joost's update failed because the backup
    was refused while the Supervisor was still in startup; the server now waits for running.
    """
    if not is_hassio(hass):
        return "geen"
    from homeassistant.components.hassio import get_supervisor_client  # noqa: PLC0415 - only with a Supervisor

    try:
        async with asyncio.timeout(SUPERVISOR_TIMEOUT):
            info = await get_supervisor_client(hass).info()
        return str(getattr(info.state, "value", info.state))
    except Exception:  # noqa: BLE001 - any failure: HA does not reach its Supervisor now
        return "weg"


def core_state(hass: HomeAssistant) -> str:
    """Home Assistant's own state by its name: running once started (CoreState.running has the value "RUNNING")."""
    return str(getattr(hass.state, "name", hass.state)).lower()


async def startup_refusal(hass: HomeAssistant) -> bool:
    """True while HA or its Supervisor is still starting (DIR-2190): then nothing begins, no backup is asked."""
    if hass.state is not CoreState.running:
        return True
    return await supervisor_state(hass) not in ("running", "weg", "geen")


async def find_addon(hass: HomeAssistant) -> str | None:
    """The slug of our installed add-on, or None."""
    if not is_hassio(hass):
        return None
    from homeassistant.components.hassio import get_supervisor_client  # noqa: PLC0415 - only with a Supervisor

    for addon in await get_supervisor_client(hass).addons.list():
        if addon.slug.endswith(ADDON_SUFFIX):
            return addon.slug
    return None


async def update_and_start(hass: HomeAssistant, slug: str, running: str | None = None) -> str | None:
    """Reload the store, update our add-on (backup first) and start it; the reason when nothing could be done, else None.

    Also when the add-on was already updated but never started (DIR-2067-6, Joost 15-12: the Supervisor's own
    auto-update or its Update button brings the add-on, never a start, so Home Assistant kept running the old
    integration): it starts whenever the add-on carries another version than the integration that runs now.
    """
    from homeassistant.components.hassio import AddonManager, get_supervisor_client  # noqa: PLC0415

    client = get_supervisor_client(hass)
    await client.store.reload()
    before = (await client.addons.addon_info(slug)).version
    manager = AddonManager(hass, _LOGGER, ADDON_NAME, slug)
    await manager.async_update_addon()
    after = (await client.addons.addon_info(slug)).version
    if after == before and (running is None or after == running):
        _LOGGER.info("Thuiswatts: no newer add-on than %s; nothing to do", before)
        # DIR-2190: told to our server as a failed update, so it is known at once and tried again later
        return f"no newer add-on in the store than {before}"
    _LOGGER.info("Thuiswatts: add-on %s -> %s, integration running %s; starting it", before, after, running)
    await manager.async_start_addon()
    return None
