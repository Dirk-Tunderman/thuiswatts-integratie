"""Never offer what the house already has (DIR-2442), whatever the brand, on Home Assistant's own discovery classes and
the gathering of ontdekt.py with a stand-in registry. Frans' devices included (HomeWizard, SolarEdge, Gree, Cast).

    ~/.local/share/thuiswatts/ha-2026.12.2/venv/bin/python tests/test_al_gekoppeld.py     (Home Assistant importable)
"""
from ipaddress import ip_address
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from homeassistant.helpers import device_registry as dr  # noqa: E402
from homeassistant.helpers.service_info.dhcp import DhcpServiceInfo  # noqa: E402
from homeassistant.helpers.service_info.ssdp import SsdpServiceInfo  # noqa: E402
from homeassistant.helpers.service_info.zeroconf import ZeroconfServiceInfo  # noqa: E402

from custom_components.thuiswatts import ontdekt  # noqa: E402


def entry(eid, domain, unique_id=None, data=None, title=None, source="user"):
    return SimpleNamespace(entry_id=eid, domain=domain, unique_id=unique_id, data=data or {}, title=title or domain, source=source)


def device(name, manufacturer, model, entries, connections=(), identifiers=(), serial=None, url=None, entry_type=None):
    return SimpleNamespace(name=name, name_by_user=None, manufacturer=manufacturer, model=model, config_entries=set(entries),
                           config_entry_id=None, connections=set(connections), identifiers=set(identifiers),
                           serial_number=serial, configuration_url=url, entry_type=entry_type)


def zc(host, type_, name, properties, hostname=None):
    return ZeroconfServiceInfo(ip_address=ip_address(host), ip_addresses=[ip_address(host)], port=80, hostname=hostname or "x.local.",
                               type=type_, name=name, properties=properties)


ENTRIES = [
    entry("hue1", "hue", "001788fffe111111", {"host": "192.168.1.10"}),
    entry("se1", "solaredge_modbus", "7E0ABCDE", {"host": "192.168.1.20", "port": 1502}),
    entry("hw1", "homewizard", "HWE-P1_5c2faf000001", {"ip_address": "192.168.1.30"}),
    entry("gree1", "gree"),
    entry("tv1", "samsungtv", "uuid:aaaa1111-2222-3333-4444-555555555555", {"host": "192.168.1.40"}),
    entry("igd1", "upnp", "uuid:router-1::urn:x", {}),
    entry("ph1", "mobile_app", "phone-1", {}),
    entry("ig1", "hue", None, {}, source="ignore"),
]
DEVICES = [
    device("Hue color lamp", "Signify Netherlands B.V.", "Hue color lamp", ["hue1"], identifiers=[("hue", "lamp-1")]),
    device("Hue Bridge", "Signify Netherlands B.V.", "Hue Bridge", ["hue1"], connections=[("mac", "00:17:88:11:11:11")]),
    device("Woonkamer", "Signify Netherlands B.V.", "Room", ["hue1"], entry_type="service"),
    device("SolarEdge SE2200", "SolarEdge", "SE2200", ["se1"], identifiers=[("solaredge_modbus", "7E0ABCDE")], serial="7E0ABCDE"),
    device("P1 Meter", "HomeWizard", "P1 Meter", ["hw1"], identifiers=[("homewizard", "5c2faf000001")], serial="5c2faf000001",
           connections=[("mac", "5c:2f:af:00:00:01")]),
    device("Tosot airco", "Gree", "Gree", ["gree1"], connections=[("mac", "04:47:ca:00:00:02")], identifiers=[("gree", "0447ca000002")]),
    device("TV", "Samsung Electronics", "UE55", ["tv1"]),
    device("Router", "ARRIS", "TG2492LG", ["igd1"], connections=[("upnp", "uuid:router-1")]),
    device("Telefoon", "Apple", "iPhone", ["ph1"]),
]
dr.async_get = lambda hass: SimpleNamespace(devices=DEVICES)  # the registry ontdekt.py reads
FLOWS = {}
hass = SimpleNamespace(config_entries=SimpleNamespace(async_entries=lambda: ENTRIES, flow=SimpleNamespace(_progress=FLOWS)))
o = ontdekt.Ontdekker(hass, lambda: None)


def oordeel(handler, init_data, unique_id=None, naam=""):
    FLOWS["f"] = SimpleNamespace(init_data=init_data)
    flow = {"flow_id": "f", "handler": handler, "context": {"unique_id": unique_id} if unique_id else {}}
    uit = o._oordelen([(flow, naam)])["f"]
    assert uit["gekeken"] is True
    return uit.get("al"), uit.get("met")


# Joost: SolarEdge coupled over Modbus, found again by the cloud integration over DHCP (no unique id of its own)
dhcp = DhcpServiceInfo(ip="192.168.1.20", hostname="target", macaddress="002702aabbcc")
assert oordeel("solaredge", dhcp, "default_discovery_unique_id") == ("ja", "SolarEdge SE2200")
# the same inverter on another address than the one set up: the brand says maybe, never silently new
assert oordeel("solaredge", DhcpServiceInfo(ip="192.168.1.21", hostname="target", macaddress="002702aabbcc")) == ("misschien", "SolarEdge SE2200")

# the same integration (HA would abort itself) and a real second bridge of the same brand
hue = lambda bid, ip: zc(ip, "_hue._tcp.local.", "Hue Bridge._hue._tcp.local.", {"bridgeid": bid, "modelid": "BSB002"})
assert oordeel("hue", hue("001788fffe111111", "192.168.1.10"), "001788fffe111111") == ("ja", "Hue Bridge")
assert oordeel("hue", hue("001788fffe222222", "192.168.1.11"), "001788fffe222222") == ("tweede", "Hue Bridge")
# added by hand in HA with another spelling: the MAC in the bridge id is the bridge
assert oordeel("hue", hue("001788FFFE111111", "192.168.1.99")) == ("ja", "Hue Bridge")
# found by HomeKit too (a protocol): the same host and maker
hk = zc("192.168.1.10", "_hap._tcp.local.", "Philips Hue._hap._tcp.local.", {"id": "AA:BB:CC:00:11:22", "md": "BSB002"})
assert oordeel("homekit_controller", hk, "aa:bb:cc:00:11:22", "Philips Hue Signify") == ("ja", "Hue Bridge")

# Frans: HomeWizard P1 already coupled (serial = MAC), a second socket of HomeWizard, Gree/Tosot over DHCP
hw = lambda serial, ptype, ip: zc(ip, "_hwenergy._tcp.local.", "hw", {"serial": serial, "product_type": ptype, "product_name": "x"})
assert oordeel("homewizard", hw("5c2faf000001", "HWE-P1", "192.168.1.31"), "HWE-P1_5c2faf000001") == ("ja", "P1 Meter")
assert oordeel("homewizard", hw("5c2faf000009", "HWE-SKT", "192.168.1.32"), "HWE-SKT_5c2faf000009") == ("tweede", "P1 Meter")
assert oordeel("gree", DhcpServiceInfo(ip="192.168.1.50", hostname="x", macaddress="0447ca000002")) == ("ja", "Tosot airco")
assert oordeel("cast", zc("192.168.1.60", "_googlecast._tcp.local.", "cc", {"id": "0123456789abcdef0123456789abcdef", "md": "Chromecast"}), "0123456789abcdef0123456789abcdef") == (None, None)

# routers: another brand is new, the same one (same UDN) is coupled
ssdp = lambda udn, maker, loc: SsdpServiceInfo(ssdp_usn=udn, ssdp_st="x", upnp={"UDN": udn, "manufacturer": maker}, ssdp_location=loc, ssdp_udn=udn)
assert oordeel("upnp", ssdp("uuid:router-2", "Compal Broadband Networks, Inc", "http://192.168.1.1:5000/x"), naam="Compal CH7465LG") == (None, None)
assert oordeel("upnp", ssdp("uuid:router-1", "ARRIS", "http://192.168.1.254:5000/x")) == ("ja", "Router")

# an unknown brand, and a phone of a brand is never the thing
assert oordeel("nanoleaf", zc("192.168.1.70", "_nanoleafapi._tcp.local.", "Canvas", {"srcvers": "1"}), "n-1234567") == (None, None)
assert oordeel("apple_tv", zc("192.168.1.71", "_airplay._tcp.local.", "tv", {}), "x-7654321") == (None, None)

# one TV found twice: the protocol's find stands behind the brand's find
FLOWS.clear()
FLOWS["a"] = SimpleNamespace(init_data=ssdp("uuid:tv-new-1", "Samsung Electronics", "http://192.168.1.80:52235/dmr"))
FLOWS["b"] = SimpleNamespace(init_data=ssdp("uuid:tv-new-2", "Samsung Electronics", "http://192.168.1.80:8001/x"))
flows = [({"flow_id": "a", "handler": "dlna_dmr", "context": {}}, "[TV] Samsung"), ({"flow_id": "b", "handler": "samsungtv", "context": {}}, "Samsung")]
uit = o._oordelen(flows)
assert uit["a"].get("zelfde") == "b" and "zelfde" not in uit["b"], uit

# nothing that identifies the house leaves it: only the verdict and a name
assert set(uit["a"]) <= {"gekeken", "al", "met", "zelfde"}

# a house whose registry cannot be read reports without a verdict (the server then judges by brand)
dr.async_get = lambda hass: (_ for _ in ()).throw(RuntimeError())
assert o._oordelen(flows) == {}
print("ok test_al_gekoppeld")
