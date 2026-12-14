"""The resident's own off-switch: "Thuiswatts op afstand".

Off means: no report and no commands, the loop does not contact the server.
The last position survives a restart (RestoreEntity); the default is on.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import STATE_OFF, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from . import ThuiswattsConfigEntry
from .const import DOMAIN


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ThuiswattsConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Add the one switch of this house."""
    async_add_entities([RemoteSwitch(entry)])


class RemoteSwitch(SwitchEntity, RestoreEntity):
    """Turns the connection with Thuiswatts on or off."""

    _attr_has_entity_name = True
    _attr_translation_key = "op_afstand"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_icon = "mdi:home-export-outline"

    def __init__(self, entry: ThuiswattsConfigEntry) -> None:
        """Bind the switch to the connection of this entry."""
        self._connection = entry.runtime_data.connection
        self._attr_unique_id = f"{entry.unique_id}_op_afstand"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, str(entry.unique_id))},
            name="Thuiswatts",
            manufacturer="Thuiswatts",
            entry_type=DeviceEntryType.SERVICE,
        )
        self._attr_is_on = True

    async def async_added_to_hass(self) -> None:
        """Restore the last position and tell the loop."""
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        self._attr_is_on = not (last is not None and last.state == STATE_OFF)
        self._connection.set_remote_enabled(self._attr_is_on)

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Resume polling."""
        self._set(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Stop polling; nothing goes to Thuiswatts while off."""
        self._set(False)

    def _set(self, on: bool) -> None:
        self._attr_is_on = on
        self._connection.set_remote_enabled(on)
        self.async_write_ha_state()
