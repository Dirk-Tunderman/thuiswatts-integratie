"""Offline test of build_report (report v3). Run with the HA venv python:
~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_report.py
No Home Assistant instance is started; hass, states and registries are stubs.
"""
import os
import sys
from datetime import datetime, timezone
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from homeassistant.const import EntityCategory  # noqa: E402
from homeassistant.helpers.device_registry import DeviceEntryType  # noqa: E402

from custom_components.thuiswatts import api  # noqa: E402

NOW = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)


def st(entity_id, state="on", **attrs):
    attrs.setdefault("friendly_name", entity_id)
    return NS(entity_id=entity_id, domain=entity_id.split(".")[0], state=state,
              name=attrs["friendly_name"], attributes=attrs, last_changed=NOW)


def ent(entity_id, platform, device_id=None, category=None, area_id=None, hidden=None, disabled=None):
    return NS(entity_id=entity_id, domain=entity_id.split(".")[0], platform=platform, device_id=device_id, area_id=area_id,
              entity_category=category, hidden_by=hidden, disabled_by=disabled, translation_key=None,
              name=None, original_name=entity_id.split(".")[1], original_device_class=None, unit_of_measurement=None)


STATES = [
    st("light.lamp", "on", brightness=100),
    st("lock.voordeur", "locked"),
    st("alarm_control_panel.alarm", "disarmed"),
    st("camera.tuin", "idle"),
    st("media_player.woonkamer", "idle"),
    st("sensor.co2", "120", unit_of_measurement="gCO2eq/kWh"),
    st("sensor.vermogen", "5", device_class="power", unit_of_measurement="W"),
    st("sensor.verborgen", "1", unit_of_measurement="gCO2eq/kWh"),
    st("sensor.sun_next_dawn", "2026-12-16T07:00:00+00:00", device_class="timestamp"),
    st("device_tracker.iphone", "unknown"),
    st("sun.sun", "below_horizon"),
    st("todo.shopping_list", "0"),
    st("update.core", "off"),
    st("switch.thuiswatts_remote_control", "on"),
    st("binary_sensor.leeg_diag", "off"),
]
ENTS = {
    "light.lamp": ent("light.lamp", "hue"),
    "media_player.woonkamer": ent("media_player.woonkamer", "cast", "d_cast"),
    "sensor.co2": ent("sensor.co2", "electricity_maps", "d_em", area_id="a_meter"),
    "sensor.verborgen": ent("sensor.verborgen", "x", hidden="user"),
    "sensor.sun_next_dawn": ent("sensor.sun_next_dawn", "sun", "d_sun", EntityCategory.DIAGNOSTIC),
    "device_tracker.iphone": ent("device_tracker.iphone", "mobile_app", "d_ip", EntityCategory.DIAGNOSTIC),
    "update.core": ent("update.core", "hassio", None, EntityCategory.CONFIG),
    "switch.thuiswatts_remote_control": ent("switch.thuiswatts_remote_control", "thuiswatts", None, EntityCategory.CONFIG),
    "binary_sensor.leeg_diag": ent("binary_sensor.leeg_diag", "x", None, disabled="user"),
}
DEVS = {
    "d_cast": NS(id="d_cast", name="Woonkamer", name_by_user=None, manufacturer="Google Inc.", model="Chromecast", area_id=None, entry_type=None),
    "d_em": NS(id="d_em", name="Electricity Maps", name_by_user="EM", manufacturer="EM", model="x", area_id=None, entry_type=DeviceEntryType.SERVICE),
    "d_sun": NS(id="d_sun", name="Sun", name_by_user=None, manufacturer=None, model=None, area_id=None, entry_type=DeviceEntryType.SERVICE),
    "d_ip": NS(id="d_ip", name="iPhone van Dirk", name_by_user=None, manufacturer="Apple", model="iPhone15,2", area_id=None, entry_type=None),
}
AREAS = {
    "a_meter": NS(id="a_meter", name="Meterkast", floor_id=None),
    "a_zolder": NS(id="a_zolder", name="Zolder", floor_id="f1"),
    "a_leeg": NS(id="a_leeg", name="Leeg", floor_id=None),
}
FLOORS = {"f1": NS(floor_id="f1", name="Begane grond", level=0)}


class States:
    def async_all(self, domains=None):
        if domains is None:
            return list(STATES)
        if isinstance(domains, str):
            domains = [domains]
        return [s for s in STATES if s.domain in domains]


# registry-only entities (disabled): no state
ENTS["sensor.iphone_battery"] = ent("sensor.iphone_battery", "mobile_app", "d_ip", EntityCategory.DIAGNOSTIC, disabled="integration")
ENTS["lock.slot_uit"] = ent("lock.slot_uit", "x", None, None, disabled="user")
ENTS["sensor.thuiswatts_zelf"] = ent("sensor.thuiswatts_zelf", "thuiswatts", None, None, disabled="integration")
ENTS["sensor.cfg_uit"] = ent("sensor.cfg_uit", "x", None, None, disabled="config_entry")
ENTS["binary_sensor.user_uit"] = ent("binary_sensor.user_uit", "x", None, None, disabled="user")
DEVS["d_host"] = NS(id="d_host", name="Host", name_by_user=None, manufacturer="Home Assistant", model=None, area_id=None, entry_type=DeviceEntryType.SERVICE, primary_config_entry="c1", config_entries={"c1"}, disabled_by=None)
for _d in DEVS.values():
    _d.__dict__.setdefault("primary_config_entry", "c1")
    _d.__dict__.setdefault("config_entries", {"c1"})
    _d.__dict__.setdefault("disabled_by", None)
hass = NS(states=States(), config_entries=NS(async_get_entry=lambda i: NS(domain="hassio") if i == "c1" else None))
api.er = NS(async_get=lambda h: NS(async_get=ENTS.get, entities=ENTS))
api.dr = NS(async_get=lambda h: NS(async_get=DEVS.get, devices=DEVS))
api.ar = NS(async_get=lambda h: NS(async_get_area=AREAS.get, async_list_areas=lambda: list(AREAS.values())))
api.fr = NS(async_get=lambda h: NS(async_get_floor=FLOORS.get))
api.machine_devices = lambda h: {}

report = api.build_report(hass, "0.2.4")
ids = [i["e"] for i in report["ander"]]
by = {i["e"]: i for i in report["ander"]}

assert report["versie"] == 3
assert [l["e"] for l in report["lampen"]] == ["light.lamp"]
for gone in ("light.lamp", "lock.voordeur", "alarm_control_panel.alarm", "camera.tuin", "sensor.verborgen", "binary_sensor.leeg_diag"):
    assert gone not in ids, gone
for here in ("media_player.woonkamer", "sensor.co2", "sensor.sun_next_dawn", "device_tracker.iphone",
             "sun.sun", "todo.shopping_list", "update.core", "switch.thuiswatts_remote_control"):
    assert here in ids, here
    for key in ("e", "s", "n", "k", "a", "f", "m", "i", "d", "c", "u", "sc", "dn", "ec", "dt", "lu"):
        assert key in by[here], (here, key)
assert by["update.core"]["ec"] == "config" and by["device_tracker.iphone"]["ec"] == "diagnostic"
assert by["sensor.co2"]["dt"] == "service" and by["sensor.co2"]["dn"] == "EM" and by["sensor.co2"]["k"] == "Meterkast"
assert by["sun.sun"]["dn"] is None and by["sun.sun"]["ec"] is None and by["sun.sun"]["lu"] == NOW.isoformat()
assert by["media_player.woonkamer"]["dn"] == "Woonkamer" and by["media_player.woonkamer"]["f"] == "Google Inc."
# order: ranked sensor, old domains, then none-category, diagnostic, config last
# energy sensor, old domains (media_player, our switch), then no category, diagnostic, config last
assert ids.index("sensor.vermogen") < ids.index("media_player.woonkamer") < ids.index("sun.sun")
assert ids.index("switch.thuiswatts_remote_control") < ids.index("sun.sun")
assert ids.index("sensor.co2") < ids.index("device_tracker.iphone") < ids.index("update.core")
assert ids[-1] == "update.core"
assert {r["n"] for r in report["ruimtes"]} == {"Meterkast", "Zolder", "Leeg"}
zolder = next(r for r in report["ruimtes"] if r["a"] == "a_zolder")
assert zolder == {"a": "a_zolder", "n": "Zolder", "f": "Begane grond", "fl": 0}
assert next(r for r in report["ruimtes"] if r["a"] == "a_leeg")["f"] is None
# every device, also one without entities; the switched-off entities, no state, never lock
assert {a["d"] for a in report["apparaten"]} == {"d_cast", "d_em", "d_sun", "d_ip", "d_host"}
host = next(a for a in report["apparaten"] if a["d"] == "d_host")
assert host == {"d": "d_host", "n": "Host", "f": "Home Assistant", "m": None, "dt": "service", "a": None, "i": "hassio", "dis": None}
uit = {u["e"]: u for u in report["uitgezet"]}
assert set(uit) == {"sensor.verborgen", "sensor.iphone_battery", "sensor.thuiswatts_zelf", "sensor.cfg_uit", "binary_sensor.user_uit", "binary_sensor.leeg_diag"}, set(uit)
assert uit["sensor.iphone_battery"] == {"e": "sensor.iphone_battery", "n": "iphone_battery", "d": "d_ip", "i": "mobile_app", "c": None, "u": None, "ec": "diagnostic", "x": "integration", "h": None, "ic": None}
assert uit["sensor.verborgen"]["x"] is None and uit["sensor.verborgen"]["h"] == "user"

# aanzetten_refusal: only sensor/binary_sensor disabled by integration or user, never ours
assert api.aanzetten_refusal(ENTS["sensor.iphone_battery"]) is None
assert api.aanzetten_refusal(ENTS["binary_sensor.user_uit"]) is None
assert api.aanzetten_refusal(None)
assert api.aanzetten_refusal(ENTS["sensor.thuiswatts_zelf"])
assert api.aanzetten_refusal(ENTS["sensor.cfg_uit"])        # disabled_by config_entry
assert api.aanzetten_refusal(ENTS["sensor.verborgen"])      # only hidden, not disabled
assert api.aanzetten_refusal(ENTS["lock.slot_uit"])
assert api.aanzetten_refusal(ENTS["light.lamp"])
assert api.aanzetten_refusal(ENTS["switch.thuiswatts_remote_control"])
assert api.aanzetten_refusal(ENTS["update.core"])

# DIR-2256: the strategy of a HomeWizard battery is the one control a member may switch on
def keuze(platform="homewizard", unique_id="HWE-P1_abc_battery_group_mode", disabled="integration", entity_id="select.p1_meter_laadstrategie"):
    e = ent(entity_id, platform, "d_p1", EntityCategory.CONFIG, disabled=disabled)
    e.unique_id = unique_id
    return e


assert api.aanzetten_refusal(keuze()) is None
assert api.aanzetten_refusal(keuze(disabled="user")) is None
assert api.aanzetten_refusal(keuze(disabled=None))                          # it is on already
assert api.aanzetten_refusal(keuze(disabled="config_entry"))
assert api.aanzetten_refusal(keuze(platform="roborock"))                    # another brand
assert api.aanzetten_refusal(keuze(unique_id="HWE-P1_abc_something"))       # another choice of HomeWizard
assert api.aanzetten_refusal(keuze(unique_id=None))
assert api.aanzetten_refusal(keuze(entity_id="switch.p1_meter_cloud"))      # never a switch
assert api.aanzetten_refusal(ent("select.zonder_uid", "homewizard", disabled="integration"))
import json  # noqa: E402
json.dumps(report)  # enums must be plain strings

# --- The icon HA shows per entity (DIR-2078-3): user icon, own icon, translation key, domain and device class ---
ICONS = {
    "entity": {"electricity_maps": {"sensor": {"carbon_intensity": {"default": "mdi:molecule-co2"}}}},
    "component": {"media_player": {"_": {"default": "mdi:cast", "state": {"off": "mdi:cast-off"}}, "tv": {"default": "mdi:television"}},
                  "device_tracker": {"_": {"default": "mdi:account"}}, "sensor": {"battery": {"default": "mdi:battery"}}},
}
ENTS["sensor.co2"].translation_key = "carbon_intensity"
ENTS["sensor.iphone_battery"].original_device_class = "battery"
STATES.append(st("sensor.eigen", "1", icon="mdi:flash"))
STATES.append(st("sensor.raar_icoon", "1", icon="<script>"))
report = api.build_report(hass, "0.2.6", ICONS)
by = {i["e"]: i for i in report["ander"]}
assert by["sensor.co2"]["ic"] == "mdi:molecule-co2"
assert by["media_player.woonkamer"]["ic"] == "mdi:cast"
assert by["device_tracker.iphone"]["ic"] == "mdi:account"
assert by["sensor.eigen"]["ic"] == "mdi:flash"
assert by["sensor.raar_icoon"]["ic"] is None and by["sensor.vermogen"]["ic"] is None
assert {u["e"]: u for u in report["uitgezet"]}["sensor.iphone_battery"]["ic"] == "mdi:battery"
assert api.build_report(hass, "0.2.6")["ander"][0]["ic"] is None or True  # without icons: no failure
STATES.remove(next(x for x in STATES if x.entity_id == "sensor.raar_icoon"))
STATES.remove(next(x for x in STATES if x.entity_id == "sensor.eigen"))
print("ok iconen")

# --- The other attributes for Alle data (DIR-2078-3): cleaned, never a location or a key; within the budget ---
STATES.append(st("device_tracker.telefoon", "home", source_type="gps", latitude=51.8, longitude=5.8, gps_accuracy=5, battery_level=80))
STATES.append(st("media_player.tv", "playing", media_title="Journaal", entity_picture="/api/media_player_proxy/x?token=abc", volume_level=0.3,
                 source_list=["HDMI 1", "TV"], groep={"a": 1}, lang="x" * 500, access_token="geheim"))
report = api.build_report(hass, "0.2.6", ICONS)
by = {i["e"]: i for i in report["ander"]}
assert by["device_tracker.telefoon"]["at"] == {"source_type": "gps", "battery_level": 80}, by["device_tracker.telefoon"]["at"]
assert by["media_player.tv"]["at"] == {"media_title": "Journaal", "volume_level": 0.3, "source_list": ["HDMI 1", "TV"]}, by["media_player.tv"]["at"]
assert by["sun.sun"]["at"] is None and "lw" in by["sun.sun"]
assert "geheim" not in json.dumps(report) and "token=" not in json.dumps(report) and "51.8" not in json.dumps(report)
api.REPORT_BUDGET = 200
report = api.build_report(hass, "0.2.6", ICONS)
assert all(i.get("at") is None for i in report["ander"]), "past the budget the attributes go"
assert {i["e"] for i in report["ander"]} >= {"media_player.tv", "device_tracker.telefoon"}, "never a value"
api.REPORT_BUDGET = 140_000
for gone in ("device_tracker.telefoon", "media_player.tv"):
    STATES.remove(next(x for x in STATES if x.entity_id == gone))
print("ok attributen")
print("ok", len(ids), "ander,", len(report["ruimtes"]), "ruimtes")

# --- A strange entity or device never stops the report (P10, Dirk 15-12: "geen stomme fouten") ---
class Boom:
    def __get__(self, obj, objtype=None):
        raise RuntimeError("kapot")


class KapotState:
    entity_id = "sensor.kapot"
    domain = "sensor"
    state = "1"
    attributes = {"device_class": ["lijst"], "unit_of_measurement": 12}
    name = Boom()
    last_changed = NOW


STATES.append(KapotState())
STATES.append(st("sensor.vreemd", "x", device_class=["lijst"], unit_of_measurement={"a": 1}, state_class=5, friendly_name={"geen": "tekst"}))
STATES.append(st("light.vreemd", "on", brightness="veel"))
STATES.append(st("media_player.niet_json", "off", device_class=object()))
DEVS["d_kapot"] = NS(id="d_kapot", name=object(), name_by_user=None, manufacturer=["x"], model=None, area_id=None, entry_type=None, config_entries=set(), disabled_by=None)
report = api.build_report(hass, "0.2.6")
json.dumps(report)
by = {i["e"]: i for i in report["ander"]}
assert "sensor.kapot" not in by, "an item that fails is skipped"
assert by["sensor.vreemd"]["c"] is None and by["sensor.vreemd"]["u"] is None and by["sensor.vreemd"]["sc"] is None
assert by["sensor.vreemd"]["n"] == "sensor.vreemd"
assert by["media_player.niet_json"]["c"] is None
assert next(l for l in report["lampen"] if l["e"] == "light.vreemd")["b"] is None
assert next(a for a in report["apparaten"] if a["d"] == "d_kapot")["n"] is None
for here in ("media_player.woonkamer", "sensor.co2", "sun.sun", "update.core"):
    assert here in by, here
assert len(report["apparaten"]) == 6
print("ok vreemde items overgeslagen of opgeschoond,", len(report["ander"]), "ander")

# --- sf and ba (DIR-2082-2, integration 0.3.0): on every lamp and every item of a table domain; never trimmed ---
STATES.append(st("climate.kamer", "heat", supported_features=1, temperature=20, min_temp=7, max_temp=30,
                 hvac_modes=["off", "heat"], current_temperature=19.5, eigen_veld="x"))
report = api.build_report(hass, "0.3.0")
lamp = next(l for l in report["lampen"] if l["e"] == "light.lamp")
assert lamp["sf"] is None and lamp["ba"] == {"brightness": 100}, lamp
by = {i["e"]: i for i in report["ander"]}
kamer = {"temperature": 20, "min_temp": 7, "max_temp": 30, "hvac_modes": ["off", "heat"], "current_temperature": 19.5}
assert by["climate.kamer"]["sf"] == 1 and by["climate.kamer"]["ba"] == kamer, by["climate.kamer"]
assert by["media_player.woonkamer"]["sf"] is None and by["media_player.woonkamer"]["ba"] == {}
for plain in ("sensor.co2", "update.core", "sun.sun"):
    assert "sf" not in by[plain] and "ba" not in by[plain], plain
api.REPORT_BUDGET = 200
report = api.build_report(hass, "0.3.0")
by = {i["e"]: i for i in report["ander"]}
assert all(i.get("at") is None for i in report["ander"])
assert by["climate.kamer"]["ba"] == kamer, "ba never goes under the budget"
api.REPORT_BUDGET = 140_000
json.dumps(report)
print("ok sf en ba in het rapport")

# DIR-2238: the address goes along only as postcode and number, and only when the house found one
report = api.build_report(hass, "0.4.5", adres={"pc": "6511RD", "nr": 20})
assert report["adres"] == {"pc": "6511RD", "nr": 20}, report.get("adres")
assert "adres" not in api.build_report(hass, "0.4.5"), "no lookup yet: no field (the server keeps what it had)"
print("ok adres in het rapport")
