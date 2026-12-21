"""Adres (DIR-2238): only postcode and house number leave the house; a default, foreign or far point is no address.

PDOK is a stand-in that answers in the shape measured on 21-12-2026 (the reverse route with `fl`, a public point in
Nijmegen gave {"type": "adres", "postcode": "6511RD", "huisnummer": 20, "afstand": 4.62}). The lookup is also checked
to send the point only to PDOK and to keep the last address when PDOK fails.

    python3 tests/test_adres.py     (no Home Assistant needed)
"""
import asyncio
import importlib
import json
import os
import sys
import types
from types import SimpleNamespace as NS

ROOT = os.path.join(os.path.dirname(__file__), "..")

if "aiohttp" not in sys.modules:
    try:
        import aiohttp  # noqa: F401
    except ImportError:
        mod = types.ModuleType("aiohttp")
        mod.ClientTimeout = lambda **kw: kw
        sys.modules["aiohttp"] = mod

pkg = types.ModuleType("thuiswatts")
pkg.__path__ = [os.path.join(ROOT, "custom_components", "thuiswatts")]  # __init__ never runs
sys.modules["thuiswatts"] = pkg
adres = importlib.import_module("thuiswatts.adres")

GEMETEN = {"response": {"numFound": 1, "docs": [{"type": "adres", "postcode": "6511RD", "huisnummer": 20, "afstand": 4.62}]}}


class Antwoord:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def json(self, content_type=None):
        return self.body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class Http:
    def __init__(self, status=200, body=GEMETEN, fout=None):
        self.status, self.body, self.fout, self.vragen = status, body, fout, []

    async def get(self, url, params=None, timeout=None):
        self.vragen.append((url, params))
        if self.fout:
            raise self.fout
        return Antwoord(self.status, self.body)


def huis(lat, lon):
    return NS(config=NS(latitude=lat, longitude=lon))


fouten = 0


def toets(naam, ok):
    global fouten
    print(("ok   " if ok else "FOUT ") + naam)
    fouten += 0 if ok else 1


async def main():
    # the point as the report's address: only postcode and number
    toets("PDOK-antwoord wordt postcode en huisnummer", adres.adres_uit(GEMETEN) == {"pc": "6511RD", "nr": 20})
    met = {"response": {"docs": [{"type": "adres", "postcode": "6681 ab", "huisnummer": 12, "huisletter": "a", "huisnummertoevoeging": "2", "afstand": 10}]}}
    toets("letter en toevoeging gaan mee, postcode zonder spatie", adres.adres_uit(met) == {"pc": "6681AB", "nr": 12, "lt": "A", "tv": "2"})
    ver = {"response": {"docs": [{"type": "adres", "postcode": "6511RD", "huisnummer": 20, "afstand": 61}]}}
    toets("verder dan 60 m is geen huis", adres.adres_uit(ver) == {"geen": "ver"})
    toets("leeg antwoord is geen huis", adres.adres_uit({"response": {"docs": []}}) == {"geen": "ver"})
    toets("rare postcode is geen adres", adres.adres_uit({"response": {"docs": [{"type": "adres", "postcode": "0123", "huisnummer": 1, "afstand": 1}]}}) == {"geen": "ver"})

    # Home Assistant's defaults and foreign points
    toets("Amsterdam van de onboarding telt niet", adres.waarom_geen(52.3731339, 4.8903147) == "standaard")
    toets("San Diego van het YAML-voorbeeld telt niet", adres.waarom_geen(32.87336, -117.22743) == "standaard")
    toets("0,0 telt niet", adres.waarom_geen(0, 0) == "standaard")
    toets("geen plek telt niet", adres.waarom_geen(None, None) == "standaard")
    toets("Parijs ligt buiten", adres.waarom_geen(48.8566, 2.3522) == "buiten")
    toets("Berlijn ligt buiten", adres.waarom_geen(52.5200, 13.4050) == "buiten")
    # Antwerpen valt in het ruwe kader; daar vangt de afstand het: het dichtste Nederlandse adres ligt kilometers verder
    toets("Antwerpen: het kader laat door, PDOK's afstand vangt het", adres.waarom_geen(51.2194, 4.4025) is None
          and adres.adres_uit({"response": {"docs": [{"type": "adres", "postcode": "4641AB", "huisnummer": 1, "afstand": 18000}]}}) == {"geen": "ver"})
    toets("Leuth ligt binnen", adres.waarom_geen(51.8320, 5.9600) is None)
    toets("een punt vlak naast Amsterdam-standaard is wel een huis", adres.waarom_geen(52.3740, 4.8910) is None)

    # the lookup: only PDOK hears the point; the report never carries it
    http = Http()
    z = adres.AdresZoeker(huis(51.84670, 5.86600), http)
    toets("voor de eerste zoektocht geen adres in het rapport", z.report() is None)
    await z.zoek(nu=1000)
    toets("na de zoektocht postcode en huisnummer", z.report() == {"pc": "6511RD", "nr": 20})
    url, params = http.vragen[0]
    toets("het punt gaat alleen naar PDOK", url == adres.PDOK_REVERSE and params["lat"] == "51.846700" and params["type"] == "adres")
    rapport = json.dumps(z.report())
    toets("het rapport draagt geen punt", "51.84" not in rapport and "5.866" not in rapport and "lat" not in rapport)

    await z.zoek(nu=2000)
    toets("binnen een dag niet opnieuw", len(http.vragen) == 1)
    await z.zoek(nu=1000 + adres.ELKE + 1)
    toets("na een dag opnieuw", len(http.vragen) == 2)
    z.hass.config.latitude = 51.8470
    await z.zoek(nu=1000 + adres.ELKE + 2)
    toets("een verzette speld meteen opnieuw", len(http.vragen) == 3)

    # PDOK fails: the last address stays
    z._http = Http(fout=TimeoutError())
    z.hass.config.latitude = 51.8471
    await z.zoek(nu=1000 + adres.ELKE + 3)
    toets("PDOK onbereikbaar: het laatste adres blijft", z.report() == {"pc": "6511RD", "nr": 20})
    z._http = Http(status=503)
    await z.zoek(nu=1000 + adres.ELKE + 4)
    toets("PDOK 503: het laatste adres blijft", z.report() == {"pc": "6511RD", "nr": 20})

    # a default point: no network at all, and the report says why
    http = Http()
    z = adres.AdresZoeker(huis(52.3731339, 4.8903147), http)
    await z.zoek(nu=1)
    toets("standaardplek: geen vraag aan PDOK", http.vragen == [] and z.report() == {"geen": "standaard"})

    # the off-switch: the loop looks up nothing
    http = Http()
    z = adres.AdresZoeker(huis(51.84670, 5.86600), http)
    z.set_enabled(False)
    adres.KIJK = 0.01
    taak = asyncio.ensure_future(z.async_run())
    await asyncio.sleep(0.05)
    taak.cancel()
    toets("schakelaar uit: geen vraag aan PDOK", http.vragen == [] and z.report() is None)


asyncio.run(main())
print("adres:", "groen" if not fouten else f"{fouten} fout")
sys.exit(1 if fouten else 0)
