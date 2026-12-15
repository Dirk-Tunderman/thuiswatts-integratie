"""Which default-off values the integration switches on to read them (DIR-2078-4).

Run with the HA venv: ~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_lezen.py
"""

import os
import sys
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from custom_components.thuiswatts import lezen  # noqa: E402


def dev(id, maker="Apple", integration="mobile_app", disabled_by=None):
    return NS(id=id, manufacturer=maker, disabled_by=disabled_by, integration=integration)


def ent(entity_id, platform, device_id, disabled_by=None):
    return NS(entity_id=entity_id, domain=entity_id.split(".")[0], platform=platform, device_id=device_id, disabled_by=disabled_by)


DEVICES = [
    dev("d_iphone"),
    dev("d_router", "ARRIS", "upnp"),
    dev("d_supervisor", "Home Assistant", "hassio"),
    dev("d_addon", "Thuiswatts", "hassio"),
    dev("d_tw", "Thuiswatts", "thuiswatts"),
    dev("d_uit", "Signify", "hue", disabled_by="user"),
]
ENTRIES = [
    ent("device_tracker.iphone", "mobile_app", "d_iphone"),
    ent("sensor.iphone_battery_level", "mobile_app", "d_iphone", "integration"),  # HA's default: on
    ent("sensor.iphone_storage", "mobile_app", "d_iphone", "user"),  # the resident's own choice: stays off
    ent("binary_sensor.iphone_focus", "mobile_app", "d_iphone", "integration"),  # on
    ent("switch.iphone_iets", "mobile_app", "d_iphone", "integration"),  # not a sensor: stays off
    ent("sensor.router_packets", "upnp", "d_router", "integration"),  # on
    ent("sensor.router_kbyte", "upnp", "d_router", "config_entry"),  # off by its whole entry: stays off
    ent("sensor.supervisor_cpu", "hassio", "d_supervisor", "integration"),  # HA's machinery: stays off
    ent("sensor.addon_cpu", "hassio", "d_addon", "integration"),
    ent("sensor.tw_iets", "thuiswatts", "d_tw", "integration"),  # ours: never
    ent("sensor.hue_batterij", "hue", "d_uit", "integration"),  # a device switched off: stays off
    ent("sensor.zonder_apparaat", "template", None, "integration"),  # no device: stays off
]

got = lezen.to_enable(DEVICES, ENTRIES, lambda d: d.integration)
assert got == ["binary_sensor.iphone_focus", "sensor.iphone_battery_level", "sensor.router_packets"], got
assert lezen.system_devices(DEVICES, ENTRIES, lambda d: d.integration) == {"d_supervisor", "d_addon", "d_tw"}
# a device whose values are all HA machinery (an update entity only) counts as machinery too
extra = [dev("d_upd", "Ubiquiti", "unifi")]
assert lezen.system_devices(extra, [ent("update.firmware", "unifi", "d_upd")], lambda d: d.integration) == {"d_upd"}
print("ok lezen: alleen HA's standaard-uit sensoren van eigen apparaten, nooit eigen keuze, systeem of iets anders")
