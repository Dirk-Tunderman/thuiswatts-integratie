"""Eufy cameras as Home Assistant camera entities, only so Home Assistant's own go2rtc can carry a live view to our app
over WebRTC (DIR-2223). Show only.

Each entity is hidden by default and has no picture of its own: its stream source is a path on Home Assistant's own
web server that serves a picture only while a member of the house tapped live in our app (eufy/kijken.py), with a
secret per tap. Opened in Home Assistant itself at any other moment, it reads nothing and wakes no camera.
"""

from __future__ import annotations

from contextlib import suppress
import logging
from typing import Any

from aiohttp import web

from homeassistant.components.camera import Camera, CameraEntityFeature
from homeassistant.components.http import KEY_HASS, HomeAssistantView
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import ThuiswattsConfigEntry
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

DATA_KIJKEN = f"{DOMAIN}_eufy_kijken"
LIVE_PAD = "/api/thuiswatts/eufy/live"


async def async_setup_entry(hass: HomeAssistant, entry: ThuiswattsConfigEntry, async_add_entities: AddEntitiesCallback) -> None:
    manager = entry.runtime_data.connection.eufy
    kijken = manager.kijken
    hass.data[DATA_KIJKEN] = kijken
    if not hass.data.get(f"{DATA_KIJKEN}_view"):
        hass.http.register_view(EufyLiveView())
        hass.data[f"{DATA_KIJKEN}_view"] = True
    entiteiten: dict[str, EufyCamera] = {}

    @callback
    def bij() -> None:
        nieuw = [EufyCamera(hass, entry, kijken, a) for a in manager.beeld_apparaten() if a["id"] not in entiteiten]
        for e in nieuw:
            entiteiten[e.serial] = e
        if nieuw:
            async_add_entities(nieuw)

    kijken.camera = lambda serial: (e if (e := entiteiten.get(serial)) is not None and e.hass is not None else None)
    manager.bij_lijst = bij
    bij()


class EufyCamera(Camera):
    """An Eufy camera or doorbell, as a stream source for go2rtc only."""

    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_entity_registry_visible_default = False
    _attr_supported_features = CameraEntityFeature.STREAM

    def __init__(self, hass: HomeAssistant, entry: ThuiswattsConfigEntry, kijken: Any, apparaat: dict[str, Any]) -> None:
        super().__init__()
        self.serial: str = apparaat["id"]
        self._kijken = kijken
        self._attr_unique_id = f"{entry.unique_id}_eufy_{self.serial}"
        self._attr_name = None
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, f"eufy_{self.serial}")}, manufacturer="Eufy",
                                            model=apparaat.get("model") or None, name=apparaat.get("naam") or f"Eufy {self.serial[-4:]}")

    async def stream_source(self) -> str | None:
        api = self.hass.config.api
        if api is None:
            return None
        schema = "https" if api.use_ssl else "http"
        return f"{schema}://127.0.0.1:{api.port}{LIVE_PAD}/{self._kijken.stream_token(self.serial)}"

    async def async_camera_image(self, width: int | None = None, height: int | None = None) -> bytes | None:
        """The last fresh picture a member asked for, never a new one (that would wake a battery camera)."""
        return self._kijken.laatste_foto.get(self.serial)


class EufyLiveView(HomeAssistantView):
    """The live Annex-B stream of the one running live view, for go2rtc on this same host. 404 without a tap."""

    url = LIVE_PAD + "/{token}"
    name = "api:thuiswatts:eufy:live"
    requires_auth = False  # the path carries a secret per tap; go2rtc has no Home Assistant login

    async def get(self, request: web.Request, token: str) -> web.StreamResponse:
        hass = request.app[KEY_HASS]
        kijken = hass.data.get(DATA_KIJKEN)
        voeding = kijken.voeding(token) if kijken is not None and isinstance(token, str) and len(token) < 80 else None
        if voeding is None:
            _LOGGER.debug("Thuiswatts Eufy live view: no live for this path")
            return web.Response(status=404)
        _LOGGER.debug("Thuiswatts Eufy live view: go2rtc reads")
        resp = web.StreamResponse(headers={"Content-Type": "application/octet-stream", "Cache-Control": "no-store"})
        await resp.prepare(request)
        q = voeding.lezer()
        try:
            while True:
                data = await q.get()
                if data is None:
                    break
                voeding.gelezen += len(data)
                await resp.write(data)
        except ConnectionResetError:
            pass
        finally:
            voeding.weg(q)
        with suppress(Exception):
            await resp.write_eof()
        return resp
