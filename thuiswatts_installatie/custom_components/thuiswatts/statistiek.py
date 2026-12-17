"""What each energy and gas counter counted per calendar month, from Home Assistant's own long-term statistics.

DIR-2102-2: the app's year overview (Inzichten) is whole from the first day, instead of growing from the day our
server first saw the house. Read only: the recorder is asked for the 'change' per month of the counters this house
already has (a sensor with state_class total or total_increasing in kWh, Wh, MWh or m³), converted to kWh and m³.
Nothing in Home Assistant changes. Only numbers go out, under the counter's entity_id: no names, no other entities.

Read at most once per REFRESH seconds (the months change slowly); the report carries the result only once after each
read, so the long poll stays as small as it was.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

_LOGGER = logging.getLogger(__name__)

TELLER_UNITS = frozenset({"kWh", "Wh", "MWh", "m³"})
TELLER_CLASSES = frozenset({"total", "total_increasing"})
UNITS = {"energy": "kWh", "volume": "m³"}
MAX_TELLERS = 30  # a house with a P1 meter, solar and a battery has about ten
MAANDEN = 13  # this month and the twelve before it
REFRESH = 3 * 3600  # seconds


def tellers(hass: HomeAssistant) -> list[str]:
    """The house's own energy and gas counters, sorted, at most MAX_TELLERS."""
    uit = []
    for state in hass.states.async_all("sensor"):
        attrs = state.attributes
        if attrs.get("state_class") in TELLER_CLASSES and attrs.get("unit_of_measurement") in TELLER_UNITS:
            uit.append(state.entity_id)
    return sorted(uit)[:MAX_TELLERS]


def begin_van(nu: datetime, maanden: int = MAANDEN) -> datetime:
    """The first moment of the month `maanden - 1` months before `nu`, in the time zone of `nu`."""
    jaar, maand = nu.year, nu.month - (maanden - 1)
    while maand < 1:
        maand += 12
        jaar -= 1
    return nu.replace(year=jaar, month=maand, day=1, hour=0, minute=0, second=0, microsecond=0)


def per_maand(rows: dict[str, list[Any]]) -> dict[str, dict[str, float]]:
    """{entity_id: {'yyyy-mm': change}} from the recorder's month rows (start as a timestamp or a datetime)."""
    uit: dict[str, dict[str, float]] = {}
    for sid, lijst in (rows or {}).items():
        per: dict[str, float] = {}
        for row in lijst or []:
            start, change = row.get("start"), row.get("change")
            if start is None or change is None:
                continue
            moment = dt_util.utc_from_timestamp(start) if isinstance(start, (int, float)) else start
            per[dt_util.as_local(moment).strftime("%Y-%m")] = round(float(change), 3)
        if per:
            uit[sid] = per
    return uit


class Statistiek:
    """The month totals, read now and then, sent once after each read."""

    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self._cache: dict[str, Any] | None = None
        self._gelezen = 0.0
        self._te_sturen = False
        self._bezig = False

    async def async_refresh(self) -> None:
        """Read the months again when REFRESH has passed; any failure keeps the last result and is tried later."""
        if self._bezig or (self._gelezen and time.monotonic() - self._gelezen < REFRESH):
            return
        self._bezig = True
        try:
            nieuw = await self._lees()
            if nieuw is not None:
                self._cache = nieuw
                self._te_sturen = True
        except Exception as err:  # noqa: BLE001 - the report goes on without the months
            _LOGGER.debug("Thuiswatts could not read the month statistics (%s)", type(err).__name__)
        finally:
            self._gelezen = time.monotonic()
            self._bezig = False

    async def _lees(self) -> dict[str, Any] | None:
        try:
            from homeassistant.components.recorder import get_instance
            from homeassistant.components.recorder.statistics import statistics_during_period
        except ImportError:
            return None
        if "recorder" not in self.hass.config.components:
            return None
        ids = tellers(self.hass)
        if not ids:
            return None
        nu = dt_util.now()
        rows = await get_instance(self.hass).async_add_executor_job(
            statistics_during_period, self.hass, dt_util.as_utc(begin_van(nu)), None, set(ids), "month", UNITS, {"change"}
        )
        maanden = per_maand(rows)
        return {"tot": nu.isoformat(timespec="seconds"), "maanden": maanden} if maanden else None

    def report(self) -> dict[str, Any] | None:
        """The months for this report, only once after each read; None otherwise."""
        return self._cache if self._te_sturen else None

    def verstuurd(self) -> None:
        """The server took the report: the months need not go again until the next read."""
        self._te_sturen = False
