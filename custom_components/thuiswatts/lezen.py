"""Read every value of the devices of the house (DIR-2078-4).

Dirk 15-12: "alles wat HA standaard uit heeft staan bij apparaten die in de app
aan staan, zet de integratie zelf aan bij het koppelen en bij een nieuw apparaat,
zonder knop per waarde. Alleen sensoren aanzetten, niets anders wijzigen in de HA."

So, at coupling (every start of the entry: also after an update) and whenever
Home Assistant adds an entity, the integration enables the sensors and binary
sensors that Home Assistant itself switched off (disabled_by "integration", its
default), on the devices of the house. Never:
- a value the resident switched off himself (disabled_by "user"), or one switched
  off by a config entry or a whole device;
- any other domain, and never a hidden flag, a name or an area: only disabled_by;
- Home Assistant's own machinery (Core, Supervisor, Host, OS, Backup, add-ons, our
  own devices): the same rule as the app's Systeem (app/src/home/link.js
  systemDevices), which keeps those devices out of the app by default;
- anything while the resident has "Thuiswatts op afstand" off.
Home Assistant reloads the config entry of an enabled entity by itself (about 30 s
later); the next report then carries its value.
"""

from __future__ import annotations

from collections.abc import Iterable
import logging
import unicodedata
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

LEZEN_DOMAINS = frozenset({"sensor", "binary_sensor"})
# Home Assistant's own machinery: kept out of the app by default, so never switched on here
SYSTEM_PLATFORMS = frozenset({"hassio", "backup", DOMAIN, "google_translate", "cloud"})
SYSTEM_MAKERS = frozenset({"home assistant", "thuiswatts"})
SYSTEM_DOMAINS = frozenset({"update", "tts", "stt", "conversation", "notify", "wake_word", "ai_task", "assist_satellite"})
MAX_PER_RUN = 500  # a house with more is finished on the next run


def _plain(value: Any) -> str | None:
    if value is None:
        return None
    return str(getattr(value, "value", value))


def _plain_name(value: Any) -> str:
    text = unicodedata.normalize("NFD", str(value or ""))
    return "".join(c for c in text if not unicodedata.combining(c)).lower().strip()


def system_devices(devices: Iterable[Any], entries: Iterable[Any], integration_of: Any) -> set[str]:
    """The ids of the devices that are Home Assistant's own machinery (the app's systemDevices)."""
    per: dict[str, list[Any]] = {}
    for entry in entries:
        if entry.device_id:
            per.setdefault(entry.device_id, []).append(entry)
    out: set[str] = set()
    for device in devices:
        lijst = per.get(device.id, [])
        if (
            _plain_name(device.manufacturer) in SYSTEM_MAKERS
            or integration_of(device) in SYSTEM_PLATFORMS
            or any(e.platform in SYSTEM_PLATFORMS for e in lijst)
            or (lijst and all(e.entity_id.split(".", 1)[0] in SYSTEM_DOMAINS for e in lijst))
        ):
            out.add(device.id)
    for device_id, lijst in per.items():
        if device_id not in out and any(e.platform in SYSTEM_PLATFORMS for e in lijst):
            out.add(device_id)
    return out


def to_enable(devices: Iterable[Any], entries: Iterable[Any], integration_of: Any) -> list[str]:
    """The entity ids to switch on: HA's default-off sensors of the house's own devices."""
    devices = list(devices)
    entries = list(entries)
    known = {d.id: d for d in devices}
    system = system_devices(devices, entries, integration_of)
    out = []
    for entry in entries:
        if (
            entry.domain in LEZEN_DOMAINS
            and _plain(entry.disabled_by) == "integration"
            and entry.platform != DOMAIN
            and entry.device_id in known
            and entry.device_id not in system
            and known[entry.device_id].disabled_by is None
        ):
            out.append(entry.entity_id)
    return sorted(out)[:MAX_PER_RUN]


def _integration_of(hass: HomeAssistant) -> Any:
    def of(device: Any) -> str | None:
        for name in ("config_entry_id", "primary_config_entry"):
            value = getattr(device, name, None)
            if isinstance(value, str):
                config = hass.config_entries.async_get_entry(value)
                return config.domain if config else None
        first = next(iter(getattr(device, "config_entries", None) or ()), None)
        config = hass.config_entries.async_get_entry(first) if first else None
        return config.domain if config else None

    return of


def enable_default_off(hass: HomeAssistant) -> list[str]:
    """Switch on HA's default-off sensors of the house's devices; returns what was switched on."""
    entities = er.async_get(hass)
    devices = dr.async_get(hass)
    all_devices = [d for item in devices.devices if (d := devices.async_get(item) if isinstance(item, str) else item) is not None]
    ids = to_enable(all_devices, list(entities.entities.values()), _integration_of(hass))
    done = []
    for entity_id in ids:
        try:
            entities.async_update_entity(entity_id, disabled_by=None)
            done.append(entity_id)
        except Exception as err:  # noqa: BLE001 - one entity never stops the rest
            _LOGGER.debug("Thuiswatts could not switch on %s (%s)", entity_id, type(err).__name__)
    if done:
        _LOGGER.info("Thuiswatts switched on %d values Home Assistant had off by default, to read them", len(done))
    return done
