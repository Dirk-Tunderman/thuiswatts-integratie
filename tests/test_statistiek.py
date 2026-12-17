"""Offline test of statistiek.py (DIR-2102-2): the month totals of the energy and gas counters from the recorder.
Run with the HA venv python: ~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_statistiek.py
No Home Assistant instance is started; hass and the recorder are stubs.
"""
import asyncio
import os
import sys
from datetime import datetime, timezone
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from homeassistant.util import dt as dt_util  # noqa: E402
import homeassistant.components.recorder as recorder  # noqa: E402
import homeassistant.components.recorder.statistics as statistics  # noqa: E402

from custom_components.thuiswatts import statistiek as S  # noqa: E402
from custom_components.thuiswatts import api  # noqa: E402

dt_util.set_default_time_zone(dt_util.get_time_zone("Europe/Amsterdam"))


def st(entity_id, state, **attrs):
    return NS(entity_id=entity_id, domain="sensor", state=state, attributes=attrs)


STATES = [
    st("sensor.p1_meter_energieafname_tarief_1", "4012.3", state_class="total_increasing", unit_of_measurement="kWh", device_class="energy"),
    st("sensor.p1_meter_energieafname_tarief_2", "3511.0", state_class="total_increasing", unit_of_measurement="kWh", device_class="energy"),
    st("sensor.gas_meter_gas", "2100.1", state_class="total_increasing", unit_of_measurement="m³", device_class="gas"),
    st("sensor.solar_wh", "9000", state_class="total", unit_of_measurement="Wh"),
    st("sensor.vermogen", "300", state_class="measurement", unit_of_measurement="W"),  # not a counter
    st("sensor.temperatuur", "20", state_class="measurement", unit_of_measurement="°C"),
]


class States:
    def async_all(self, domain=None):
        return [s for s in STATES if domain is None or s.domain == domain]


class Recorder:
    def __init__(self):
        self.calls = []

    async def async_add_executor_job(self, fn, *args):
        self.calls.append(args)
        return fn(*args)


REC = Recorder()
HASS = NS(states=States(), config=NS(components={"recorder", "thuiswatts"}))
JAN = datetime(2026, 1, 1, tzinfo=dt_util.get_time_zone("Europe/Amsterdam")).timestamp()
DEC = datetime(2026, 12, 1, tzinfo=dt_util.get_time_zone("Europe/Amsterdam")).timestamp()


def fake_stats(hass, start, end, ids, period, units, types):
    assert period == "month" and units == {"energy": "kWh", "volume": "m³"} and types == {"change"}
    assert end is None and start.tzinfo is not None
    return {
        "sensor.p1_meter_energieafname_tarief_1": [{"start": JAN, "change": 150.12345}, {"start": DEC, "change": 70.0}],
        "sensor.gas_meter_gas": [{"start": JAN, "change": 120.5}, {"start": DEC, "change": None}],
    }


def main():
    ok = 0
    assert S.tellers(HASS) == ["sensor.gas_meter_gas", "sensor.p1_meter_energieafname_tarief_1", "sensor.p1_meter_energieafname_tarief_2", "sensor.solar_wh"]
    ok += 1
    nu = datetime(2026, 12, 17, 11, 0, tzinfo=dt_util.get_time_zone("Europe/Amsterdam"))
    assert S.begin_van(nu) == nu.replace(year=2025, month=12, day=1, hour=0, minute=0)
    assert S.begin_van(nu.replace(month=1)) == nu.replace(year=2025, month=1, day=1, hour=0, minute=0)
    ok += 1
    # a month that starts at local midnight is that month, also as UTC (31 Dec 23:00 UTC is January)
    assert S.per_maand({"x": [{"start": JAN, "change": 1}]}) == {"x": {"2026-01": 1.0}}
    assert S.per_maand({"x": [{"start": None, "change": 1}], "y": []}) == {}
    ok += 1

    recorder.get_instance = lambda hass: REC
    statistics.statistics_during_period = fake_stats
    s = S.Statistiek(HASS)
    assert s.report() is None
    asyncio.run(s.async_refresh())
    r = s.report()
    assert r["maanden"] == {"sensor.p1_meter_energieafname_tarief_1": {"2026-01": 150.123, "2026-12": 70.0}, "sensor.gas_meter_gas": {"2026-01": 120.5}}, r
    assert set(REC.calls[0][3]) == set(S.tellers(HASS))
    ok += 1
    # sent once; not read again within REFRESH
    s.verstuurd()
    assert s.report() is None
    asyncio.run(s.async_refresh())
    assert len(REC.calls) == 1
    ok += 1
    # a failing recorder keeps the report going without the months
    def kapot(*a):
        raise RuntimeError("db")
    statistics.statistics_during_period = kapot
    s2 = S.Statistiek(HASS)
    asyncio.run(s2.async_refresh())
    assert s2.report() is None
    # without the recorder: nothing
    s3 = S.Statistiek(NS(states=States(), config=NS(components={"thuiswatts"})))
    asyncio.run(s3.async_refresh())
    assert s3.report() is None
    ok += 1
    print(f"statistiek: {ok}/6 ok")


if __name__ == "__main__":
    main()
