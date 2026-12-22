"""Thuiswatts: show the house in the Thuiswatts app, and control its devices on request.

The integration only talks outbound to the Thuiswatts server. It reports the
devices of the house and runs commands: lights, machines and media players (the
older commands), and from 0.3.0 any controllable device by the table in
bediening.py. Locks, alarm panels, cameras, sirens and updates are refused here,
whatever the server sends (see api.refusal_reason and bediening.bedien_refusal).
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
import re
from typing import Any
from urllib.parse import urlsplit

try:  # Home Assistant 2026 validates config with probatio, older versions with voluptuous.
    import probatio as vol
except ImportError:  # pragma: no cover
    import voluptuous as vol

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import config_entry_oauth2_flow, config_validation as cv, http
from homeassistant.helpers.config_entry_oauth2_flow import (
    AUTH_CALLBACK_PATH,
    HEADER_FRONTEND_BASE,
)
from homeassistant.helpers.typing import ConfigType
from homeassistant.loader import async_get_integration

from .api import Connection
from .const import (
    CLIENT_ID,
    CONF_EUFY_CLOUD,
    CONF_JEEP_CLOUD,
    CONF_SERVER,
    DEFAULT_SERVER,
    DOMAIN,
    PATH_AUTHORIZE,
    PATH_TOKEN,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SWITCH]

# TEST ONLY: `thuiswatts: server: http://127.0.0.1:5999` in configuration.yaml
# points the integration at a local test server. A resident never sets this.
CONFIG_SCHEMA = vol.Schema(
    {DOMAIN: vol.Schema({vol.Optional(CONF_SERVER): cv.url, vol.Optional(CONF_EUFY_CLOUD): cv.url, vol.Optional(CONF_JEEP_CLOUD): cv.url})},
    extra=vol.ALLOW_EXTRA,
)

DATA_SERVER = f"{DOMAIN}_server"
DATA_EUFY_CLOUD = f"{DOMAIN}_eufy_cloud"  # TEST ONLY (DIR-2207)
DATA_JEEP_CLOUD = f"{DOMAIN}_jeep_cloud"  # TEST ONLY (DIR-2250)

# An address in the house: the same rule as the Thuiswatts server's check of the way back.
_IN_HOUSE = re.compile(
    r"^(?:[a-z0-9-]{1,63}\.local|localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})$",
    re.IGNORECASE,
)


@dataclass
class ThuiswattsData:
    """What one config entry keeps while it runs."""

    connection: Connection


type ThuiswattsConfigEntry = ConfigEntry[ThuiswattsData]


class ThuiswattsImplementation(
    config_entry_oauth2_flow.LocalOAuth2ImplementationWithPkce
):
    """Inloggen met Thuiswatts: OAuth2 with PKCE and no client secret.

    The base class makes one code verifier per instance, and one instance lives
    for the whole Home Assistant run, so every login would reuse it. We make a
    fresh verifier per flow instead and keep it by flow id until the token request.
    """

    def __init__(self, hass: HomeAssistant, server: str) -> None:
        """Point the implementation at our server."""
        super().__init__(
            hass,
            DOMAIN,
            client_id=CLIENT_ID,
            authorize_url=f"{server}{PATH_AUTHORIZE}",
            token_url=f"{server}{PATH_TOKEN}",
        )
        self._verifiers: dict[str, str] = {}

    @property
    def name(self) -> str:
        """Name shown if Home Assistant ever lists implementations."""
        return "Thuiswatts"

    @property
    def redirect_uri(self) -> str:
        """Back to this Home Assistant itself, at the address the browser uses.

        Home Assistant's default is My Home Assistant whenever `my` is loaded.
        That page only works when the browser already stored the address of
        this Home Assistant; otherwise it asks the resident to type it, and
        its suggestion (homeassistant.local:8123) is wrong for an instance on
        another name or port. The address the browser uses comes with every
        flow request (HA-Frontend-Base). Our server accepts only an address
        in the house as the way back, so anything else keeps the default.
        """
        request = http.current_request.get()
        base = request.headers.get(HEADER_FRONTEND_BASE) if request else None
        if base:
            parts = urlsplit(base)
            if (
                parts.scheme in ("http", "https")
                and parts.hostname
                and _IN_HOUSE.match(parts.hostname)
                and parts.path in ("", "/")
                and not parts.username
                and not parts.query
            ):
                return f"{parts.scheme}://{parts.netloc}{AUTH_CALLBACK_PATH}"
        return super().redirect_uri

    async def async_generate_authorize_url(self, flow_id: str) -> str:
        """Make a fresh verifier for this flow, then build the URL."""
        if len(self._verifiers) > 50:  # abandoned logins; keep the dict small
            self._verifiers.clear()
        # extra_authorize_data reads self.code_verifier; the base method reads it
        # before its first await, so concurrent flows cannot mix them up.
        self.code_verifier = self.generate_code_verifier(128)
        self._verifiers[flow_id] = self.code_verifier
        return await super().async_generate_authorize_url(flow_id)

    async def async_resolve_external_data(self, external_data: Any) -> dict:
        """Swap the code for tokens with the verifier of this flow."""
        state = external_data["state"]
        verifier = self._verifiers.pop(state["flow_id"], self.code_verifier)
        return await self._token_request(
            {
                "grant_type": "authorization_code",
                "code": external_data["code"],
                "redirect_uri": state["redirect_uri"],
                "code_verifier": verifier,
            }
        )


@callback
def async_register_implementation(hass: HomeAssistant) -> None:
    """Register our login once. Safe to call again.

    async_setup only runs at startup when the integration has an entry or YAML,
    so the config flow calls this too before the very first login.
    """
    implementations = hass.data.get(config_entry_oauth2_flow.DATA_IMPLEMENTATIONS, {})
    if DOMAIN in implementations.get(DOMAIN, {}):
        return
    server = hass.data.get(DATA_SERVER, DEFAULT_SERVER)
    config_entry_oauth2_flow.async_register_implementation(
        hass, DOMAIN, ThuiswattsImplementation(hass, server)
    )


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Read the test-only server override and register the login."""
    server = config.get(DOMAIN, {}).get(CONF_SERVER, DEFAULT_SERVER).rstrip("/")
    if server != DEFAULT_SERVER:
        _LOGGER.warning("Thuiswatts uses test server %s", server)
    hass.data[DATA_SERVER] = server
    if eufy_cloud := config.get(DOMAIN, {}).get(CONF_EUFY_CLOUD):
        _LOGGER.warning("Thuiswatts uses the fake Eufy cloud %s", eufy_cloud)
        hass.data[DATA_EUFY_CLOUD] = eufy_cloud.rstrip("/")
    if jeep_cloud := config.get(DOMAIN, {}).get(CONF_JEEP_CLOUD):
        _LOGGER.warning("Thuiswatts uses the fake Jeep cloud %s", jeep_cloud)
        hass.data[DATA_JEEP_CLOUD] = jeep_cloud.rstrip("/")
    async_register_implementation(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ThuiswattsConfigEntry) -> bool:
    """Start the long-poll loop for this house."""
    async_register_implementation(hass)
    implementation = (
        await config_entry_oauth2_flow.async_get_config_entry_implementation(hass, entry)
    )
    session = config_entry_oauth2_flow.OAuth2Session(hass, entry, implementation)
    integration = await async_get_integration(hass, DOMAIN)
    connection = Connection(
        hass,
        entry,
        session,
        hass.data.get(DATA_SERVER, DEFAULT_SERVER),
        str(integration.version),
    )
    entry.runtime_data = ThuiswattsData(connection=connection)

    # The switch first, so the loop knows whether the resident switched it off.
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    # DIR-2223: Eufy cameras as hidden camera entities, only as go2rtc's source for a live view. A house where the
    # camera platform does not load keeps its coupling: live is then refused, nothing else changes (P10).
    try:
        await hass.config_entries.async_forward_entry_setups(entry, [Platform.CAMERA])
        connection.camera_geladen = True
    except Exception as err:  # noqa: BLE001
        _LOGGER.warning("Thuiswatts camera platform not loaded (%s); Eufy live is off", type(err).__name__)
    # Cancelled by Home Assistant when the entry unloads.
    entry.async_create_background_task(
        hass, connection.async_run(), f"{DOMAIN} poll {entry.entry_id}"
    )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ThuiswattsConfigEntry) -> bool:
    """Stop the loop (by unloading) and the switch."""
    platforms = [*PLATFORMS, *([Platform.CAMERA] if getattr(entry.runtime_data.connection, "camera_geladen", False) else [])]
    return await hass.config_entries.async_unload_platforms(entry, platforms)
