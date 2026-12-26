"""Is a device Home Assistant found already in the house (DIR-2442)? One rule for every brand, never an exception.

Home Assistant only compares a discovery with the config entries of the same integration: SolarEdge's cloud finds an
inverter that is coupled over Modbus and offers it again. This module compares a found device with everything the house
has, by any integration, on fixed characteristics: unique id, serial number, MAC address and host. They never leave the
house: the report carries only the verdict and the name of the device it matched.

  ja         the same id, serial number or MAC address, or the same host and brand: not offered
  misschien  the same brand or the same host, and nothing to tell them apart: shown apart, a second tap confirms
  tweede     the same integration, and Home Assistant's own unique id says it is another one: offered with a note
  None       new

Pure: plain values in, plain values out. ontdekt.py gathers them from Home Assistant.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import re
from typing import Any
from urllib.parse import urlparse

# A protocol every kind of brand speaks: its domain says nothing about which device this is (al-gekoppeld.js: the same).
PROTOCOL = frozenset({
    "upnp", "dlna_dmr", "dlna_dms", "homekit_controller", "zeroconf", "ssdp", "mqtt", "matter", "zha", "zwave_js",
    "esphome", "bluetooth", "thread", "otbr",
})
# Entries and devices a discovery can never be: ourselves, the phones, Home Assistant itself.
NIET_VERGELIJKEN = frozenset({"thuiswatts", "mobile_app", "hassio", "sun", "backup"})
STOPWOORD = frozenset({"home", "smart", "the", "unknown", "none", "new", "device", "digital", "media", "group", "electronics"})
# Where a discovery says which device it is (zeroconf properties, integration discovery data), lower case.
ID_SLEUTELS = frozenset({"serial", "serialnumber", "serial_number", "sn", "uuid", "deviceid", "device_id", "hwid", "id"})
MAC_SLEUTELS = frozenset({"mac", "macaddress", "mac_address", "bridgeid"})
GEEN_ID = frozenset({"default_discovery_unique_id"})
MAC = re.compile(r"^[0-9a-f]{12}$")
EUI = re.compile(r"^([0-9a-f]{6})fffe([0-9a-f]{6})$")


def norm(value: Any) -> str | None:
    """An id as it compares: lower case, letters and digits only; too short or one repeated sign says nothing."""
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    s = str(value).strip().lower()
    s = s.removeprefix("uuid:").split("::")[0]
    s = re.sub(r"[^a-z0-9]", "", s)
    return s if len(s) >= 6 and len(set(s)) > 1 else None


def mac(value: Any) -> str | None:
    """The 6-byte address in a value that is one (also as the EUI-64 of a bridge id), or None."""
    s = norm(value)
    if not s:
        return None
    if m := EUI.match(s):
        return m[1] + m[2]
    return s if MAC.match(s) else None


def host(value: Any) -> str | None:
    """An address or host name of this network, from a host or a URL; a bare name (an add-on) says nothing."""
    if value is None or isinstance(value, (bool, int, float)):
        return None
    s = str(value).strip().lower()
    if "://" in s:
        s = urlparse(s).hostname or ""
    elif s.count(":") == 1:
        s = s.split(":")[0]
    s = s.split("%")[0].strip("[]").rstrip(".")
    if s in ("", "localhost", "127.0.0.1", "::1", "0.0.0.0") or not ("." in s or ":" in s):
        return None
    return s


def familie(domain: str) -> str:
    """solaredge_modbus is SolarEdge, androidtv_remote is Android TV."""
    return re.sub(r"_(modbus|remote|local|cloud|cloudless)$", "", domain or "")


def woorden(text: Any) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", str(text or "").lower()) if w]


def merk(fabrikant: Any) -> str | None:
    """The brand of a manufacturer's name: its first telling word."""
    return next((w for w in woorden(fabrikant) if len(w) >= 3 and w not in STOPWOORD), None)


class Kenmerken:
    """The fixed characteristics of one thing: ids, MAC addresses, hosts."""

    def __init__(self) -> None:  # noqa: D107
        self.ids: set[str] = set()
        self.macs: set[str] = set()
        self.hosts: set[str] = set()

    def id(self, value: Any) -> None:
        """A serial number or unique id; a MAC address among them counts as one too."""
        if s := norm(value):
            self.ids.add(s)
        if m := mac(value):
            self.macs.add(m)

    def mac(self, value: Any) -> None:
        if m := mac(value):
            self.macs.add(m)

    def host(self, value: Any) -> None:
        if h := host(value):
            self.hosts.add(h)

    def unique(self, value: Any) -> None:
        """A unique id, and its last part when the integration put the model before the serial (HWE-P1_5c2f...)."""
        self.id(value)
        if isinstance(value, str) and "_" in value:
            self.id(value.rsplit("_", 1)[1])

    def gelijk(self, ander: Kenmerken) -> bool:
        return bool((self.ids | self.macs) & (ander.ids | ander.macs))


def vondst(flow_id: str, handler: str, unique_id: Any, init_data: Any, naam: str) -> dict[str, Any]:
    """What a discovery says about its device, from the data Home Assistant started the flow with."""
    k = Kenmerken()
    fabrikant = None
    uniek = unique_id if isinstance(unique_id, str) and unique_id not in GEEN_ID and unique_id != handler else None
    if uniek:
        k.unique(uniek)

    def lees(data: Mapping[str, Any]) -> None:
        nonlocal fabrikant
        for key, value in data.items():
            key = str(key).lower()
            if key in ID_SLEUTELS:
                k.id(value)
            elif key in MAC_SLEUTELS:
                k.mac(value)
            elif key in ("host", "ip", "ip_address", "hostname"):
                k.host(value)
            elif key == "manufacturer":
                fabrikant = fabrikant or value

    if isinstance(init_data, Mapping):
        lees(init_data)
    elif init_data is not None:
        for attr in ("host", "ip", "ip_address", "hostname", "ssdp_location"):
            k.host(getattr(init_data, attr, None))
        k.mac(getattr(init_data, "macaddress", None))
        k.mac(getattr(init_data, "address", None))
        k.id(getattr(init_data, "serial_number", None))
        k.id(getattr(init_data, "ssdp_udn", None))
        fabrikant = getattr(init_data, "manufacturer", None)
        upnp = getattr(init_data, "upnp", None)
        if isinstance(upnp, Mapping):
            k.id(upnp.get("serialNumber"))
            k.id(upnp.get("UDN"))
            fabrikant = fabrikant or upnp.get("manufacturer")
        for attr in ("properties", "config"):
            data = getattr(init_data, attr, None)
            if isinstance(data, Mapping):
                lees(data)
    return {"flow": flow_id, "handler": handler, "uniek": norm(uniek), "k": k, "merk": merk(fabrikant), "naam": naam}


def ding(naam: str | None, domeinen: Iterable[str], fabrikant: Any = None, model: Any = None, uniek: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """A device or config entry of the house; fill its `k` with what identifies it. uniek: {domain: unique id}."""
    d = {
        "naam": naam,
        "domeinen": set(domeinen),
        "merk": merk(fabrikant),
        "uniek": {k: n for k, v in (uniek or {}).items() if (n := norm(v))},
        "brug": bool(re.search(r"bridge|hub|gateway", f"{model or ''} {naam or ''}", re.IGNORECASE)),
        "k": Kenmerken(),
    }
    for value in (uniek or {}).values():
        d["k"].unique(value)
    return d


def zelfde_merk(v: Mapping[str, Any], d: Mapping[str, Any]) -> bool:
    if v["handler"] not in PROTOCOL:
        f = familie(v["handler"])
        return f == d["merk"] or f in {familie(x) for x in d["domeinen"]}
    return bool(d["merk"]) and (d["merk"] == v["merk"] or d["merk"] in woorden(v["naam"]))


def oordeel(v: Mapping[str, Any], dingen: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    """(al, met): the verdict on a found device against everything the house has."""
    # the bridge or hub first, so its name is the one we say
    dingen = sorted(dingen, key=lambda d: not d["brug"])
    for d in dingen:
        if v["k"].gelijk(d["k"]):
            return "ja", d["naam"]
    van_merk = [d for d in dingen if zelfde_merk(v, d)]
    # another one: every match of the brand is this very integration, and each has another unique id
    ander = bool(v["uniek"] and van_merk) and all(d["uniek"].get(v["handler"], v["uniek"]) != v["uniek"] for d in van_merk)
    op_host = [d for d in dingen if v["k"].hosts & d["k"].hosts]
    for d in op_host:
        if d in van_merk:
            return ("misschien" if ander else "ja"), d["naam"]
    if van_merk:
        return ("tweede" if ander else "misschien"), van_merk[0]["naam"]
    if op_host:
        return "misschien", op_host[0]["naam"]
    return None, None


def zelfde(vondsten: list[dict[str, Any]]) -> dict[str, str]:
    """{flow of a protocol's find: flow of the brand's find of the same device}: one device stands once."""
    uit: dict[str, str] = {}
    for v in vondsten:
        if v["handler"] not in PROTOCOL:
            continue
        for w in vondsten:
            if w["handler"] in PROTOCOL:
                continue
            op_host = v["k"].hosts & w["k"].hosts and (not (v["merk"] and w["merk"]) or v["merk"] == w["merk"])
            if v["k"].gelijk(w["k"]) or op_host:
                uit[v["flow"]] = w["flow"]
                break
    return uit
