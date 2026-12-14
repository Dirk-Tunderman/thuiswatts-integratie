"""Config flow: Inloggen met Thuiswatts (OAuth2), nothing to type or paste."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

from homeassistant.config_entries import SOURCE_REAUTH, ConfigFlowResult
from homeassistant.helpers import config_entry_oauth2_flow

from . import async_register_implementation
from .const import DOMAIN


class ThuiswattsFlowHandler(
    config_entry_oauth2_flow.AbstractOAuth2FlowHandler, domain=DOMAIN
):
    """Log in with Thuiswatts; one entry per house."""

    DOMAIN = DOMAIN

    @property
    def logger(self) -> logging.Logger:
        """Logger for the OAuth2 helper."""
        return logging.getLogger(__name__)

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Make sure our login exists, then go straight to Thuiswatts."""
        # With a single implementation the helper skips the pick step.
        async_register_implementation(self.hass)
        return await super().async_step_user(user_input)

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """The server answered 401: ask the resident to log in again."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Confirm, then run the same login as the first time."""
        if user_input is None:
            return self.async_show_form(
                step_id="reauth_confirm",
                description_placeholders={"huis": self._get_reauth_entry().title},
            )
        return await self.async_step_user()

    async def async_oauth_create_entry(self, data: dict) -> ConfigFlowResult:
        """Create the entry for this house, or update it after a new login."""
        token = data["token"]
        house_id = token.get("house_id")
        if not isinstance(house_id, str) or not house_id:
            return self.async_abort(reason="oauth_error")
        title = f"Thuiswatts · {token.get('huis') or 'huis'}"

        existing = await self.async_set_unique_id(house_id)
        if self.source == SOURCE_REAUTH:
            # Logging in again must be for the same house.
            self._abort_if_unique_id_mismatch(reason="wrong_house")
            return self.async_update_reload_and_abort(
                self._get_reauth_entry(), title=title, data=data
            )
        if existing is not None:
            # Koppel on a house that is already linked: the app's "Opnieuw
            # koppelen" after the server refused the old login (DIR-2069-D).
            # Renew the login and restart; the reload ends a waiting reauth.
            return self.async_update_reload_and_abort(
                existing, title=title, data=data, reason="relinked"
            )
        return self.async_create_entry(title=title, data=data)
