"""The house's own address, for the waste calendar (DIR-2238): only postcode and house number leave the house.

Home Assistant knows where the house is: the location the installer or resident set under Settings > System > General
(`hass.config.latitude`, `hass.config.longitude`, the zone Home). PDOK's Locatieserver, the Dutch government's free
address service without a key, turns that point into the nearest address. The point itself goes only to PDOK, never to
our server: the report carries `adres` as {"pc": "6511PP", "nr": 6, "lt": "A", "tv": "2"} (letter and addition only
when the address has them), or {"geen": <why>} when the point is no address we trust:

    standaard  the point is one of Home Assistant's own defaults, or 0,0: nobody set it
    buiten     the point lies outside the Netherlands (PDOK only knows Dutch addresses)
    ver        the nearest address is further than MAX_AFSTAND metres: the pin is not on a house

Once a day, and again within the hour when the location changes; nothing while the integration's switch is off. A failed lookup keeps the last address; before the
first answer the report has no `adres` at all (the server then keeps what it had). Nothing here stores anything.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any

from aiohttp import ClientTimeout

_LOGGER = logging.getLogger(__name__)

PDOK_REVERSE = "https://api.pdok.nl/bzk/locatieserver/search/v3_1/reverse"
# Home Assistant's own default points (a house that kept one never set its location). Read 21-12-2026:
# home-assistant/frontend src/onboarding/onboarding-location.ts (Amsterdam: the map's start, saved when the installer
# presses Next without touching it) and home-assistant/core homeassistant/core_config.py (0,0: the empty Config).
# The Detect button there gives a browser or geo-IP point, at best a city centre: that one passes, and the page shows
# the address it found with "Klopt niet?" (DIR-2238).
STANDAARD = ((52.3731339, 4.8903147), (0.0, 0.0))
# the Netherlands, generously (Rottumeroog to Eijsden, Cadzand to Bad Nieuweschans); a rough box, so a point just over
# the border (Antwerpen, Aachen) passes it and is caught by MAX_AFSTAND: PDOK's nearest Dutch address is far from it
NL = (50.70, 53.60, 3.30, 7.25)
MAX_AFSTAND = 60.0  # metres from the pin to the nearest address; further is no house
ELKE = 24 * 3600  # a fresh lookup once a day
KIJK = 3600  # look at the location every hour; a moved pin is looked up then
PDOK_TIMEOUT = 10

_PC = re.compile(r"^[1-9][0-9]{3}[A-Z]{2}$")
_LT = re.compile(r"^[A-Za-z]$")
_TV = re.compile(r"^[A-Za-z0-9]{1,4}$")


def waarom_geen(lat: Any, lon: Any) -> str | None:
    """Why this point is no address to look up, or None when it is fine."""
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        return "standaard"
    if any(abs(lat - a) < 1e-4 and abs(lon - b) < 1e-4 for a, b in STANDAARD):
        return "standaard"
    if not (NL[0] <= lat <= NL[1] and NL[2] <= lon <= NL[3]):
        return "buiten"
    return None


def adres_uit(antwoord: Any) -> dict[str, Any]:
    """PDOK's answer as the report's `adres`: only postcode, number, letter and addition; or {"geen": "ver"}."""
    docs = (((antwoord or {}).get("response") or {}).get("docs")) or []
    doc = next((d for d in docs if isinstance(d, dict) and d.get("type") == "adres"), None)
    if not doc:
        return {"geen": "ver"}
    afstand = doc.get("afstand")
    if not isinstance(afstand, (int, float)) or afstand > MAX_AFSTAND:
        return {"geen": "ver"}
    pc, nr = str(doc.get("postcode") or "").replace(" ", "").upper(), doc.get("huisnummer")
    if not _PC.match(pc) or not isinstance(nr, int) or not 0 < nr < 100000:
        return {"geen": "ver"}
    uit: dict[str, Any] = {"pc": pc, "nr": nr}
    if isinstance(lt := doc.get("huisletter"), str) and _LT.match(lt):
        uit["lt"] = lt.upper()
    if isinstance(tv := doc.get("huisnummertoevoeging"), str) and _TV.match(tv):
        uit["tv"] = tv.upper()
    return uit


class AdresZoeker:
    """Looks up the house's address from its own location; `report()` is what goes along with every poll."""

    def __init__(self, hass: Any, http: Any) -> None:
        self.hass = hass
        self._http = http
        self._adres: dict[str, Any] | None = None
        self._punt: tuple[float, float] | None = None
        self._gezocht = 0.0
        self.enabled = True  # the integration's own off-switch: off, no lookup (like Samsung and Eufy)

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = enabled

    def report(self) -> dict[str, Any] | None:
        return dict(self._adres) if self._adres is not None else None

    def _hier(self) -> tuple[Any, Any]:
        return getattr(self.hass.config, "latitude", None), getattr(self.hass.config, "longitude", None)

    async def zoek(self, nu: float | None = None) -> None:
        """Look up the address when the point moved or a day passed; a failure keeps the last answer."""
        nu = time.monotonic() if nu is None else nu
        lat, lon = self._hier()
        punt = (lat, lon)
        if punt == self._punt and self._adres is not None and nu - self._gezocht < ELKE:
            return
        if (reden := waarom_geen(lat, lon)) is not None:
            self._punt, self._gezocht, self._adres = punt, nu, {"geen": reden}
            return
        try:
            resp = await self._http.get(
                PDOK_REVERSE,
                params={"lat": f"{float(lat):.6f}", "lon": f"{float(lon):.6f}", "type": "adres", "rows": "1",
                        "fl": "type,postcode,huisnummer,huisletter,huisnummertoevoeging,afstand"},
                timeout=ClientTimeout(total=PDOK_TIMEOUT),
            )
            async with resp:
                if resp.status != 200:
                    raise RuntimeError(f"PDOK {resp.status}")
                antwoord = await resp.json(content_type=None)
        except Exception as err:  # noqa: BLE001 - no address this hour; the last one stays
            _LOGGER.debug("Thuiswatts could not look up the address (%s)", type(err).__name__)
            return
        self._punt, self._gezocht, self._adres = punt, nu, adres_uit(antwoord)

    async def async_run(self) -> None:
        """Look now, then every hour (cancelled on unload)."""
        while True:
            try:
                if self.enabled:
                    await self.zoek()
            except Exception:  # noqa: BLE001 - the address is an extra, never a reason to stop
                _LOGGER.debug("Thuiswatts address lookup failed", exc_info=True)
            await asyncio.sleep(KIJK)
