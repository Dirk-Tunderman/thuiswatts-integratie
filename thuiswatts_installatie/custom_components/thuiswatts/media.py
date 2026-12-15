"""Media players (DIR-2082): a tv, Chromecast or speaker, on a resident's own request.

The Thuiswatts assistant may switch a media player on or off, pause it, let it
play on, and set its volume; nothing else (no app, no source, no media to play).
The server only sends such a command when a member of the house asked for it in
that turn. Here it is checked again, whatever the server sends: only an existing
media_player entity, only these five services, a volume between 0 and 1, and
never a media player on the same device as a lock, alarm panel or camera.
"""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er

from .const import REFUSED_DOMAINS

MEDIA_DOMAIN = "media_player"
MEDIA_SERVICES = frozenset({"turn_on", "turn_off", "media_pause", "media_play", "volume_set"})
MEDIA_WAIT = 8  # seconds for the player to reach the expected state (a Chromecast takes a few)

# The states a player may show after each service. Switched on, a Chromecast shows idle or playing, a tv on; switched
# off, some tvs show standby.
_ON = frozenset({"on", "idle", "playing", "paused", "buffering"})
EXPECTED = {
    "turn_on": _ON,
    "turn_off": frozenset({"off", "standby"}),
    "media_pause": frozenset({"paused", "idle"}),
    "media_play": frozenset({"playing", "buffering"}),
    "volume_set": _ON,
}


def volume_level(value: Any) -> float | None:
    """The requested volume as 0..1 (two decimals); None when absent or invalid."""
    if value is None or isinstance(value, bool):
        return None
    try:
        level = float(value)
    except (TypeError, ValueError):
        return None
    if level != level or level < 0 or level > 1:  # NaN or out of range
        return None
    return round(level, 2)


def _on_security_device(hass: HomeAssistant, entity_id: str) -> bool:
    """Whether the player shares its device with a lock, alarm panel or camera."""
    registry = er.async_get(hass)
    entry = registry.async_get(entity_id)
    if entry is None or entry.device_id is None:
        return False
    return any(
        e.domain in REFUSED_DOMAINS
        for e in er.async_entries_for_device(registry, entry.device_id, include_disabled_entities=True)
    )


def media_refusal(hass: HomeAssistant, entity_id: str, service: Any, volume: Any) -> str | None:
    """Why this media command is refused, or None when it may run."""
    if service not in MEDIA_SERVICES:
        return "service not allowed"
    if hass.states.get(entity_id) is None:
        return "entity does not exist"
    if service == "volume_set" and volume_level(volume) is None:
        return "no valid volume"
    if _on_security_device(hass, entity_id):
        return "part of a lock, alarm or camera"
    return None
