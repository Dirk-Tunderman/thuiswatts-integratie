"""A poll that gets an error status is never a refused login (DIR-2067-6).

Joost, 15-12: after updating to 0.3.2 his full report (87-110 KB) got a 413 from our proxy (64 KB). The plain 4xx was
taken for a refused login: polling stopped and HA asked to log in again, so his house went dark until he acted. Now
only 401 (the server) and a refused token refresh stop the loop; 413, 422, 5xx try again later.

    python3 tests/test_poll_status.py     (with Home Assistant importable, e.g. the venv of HA 2026.12.2)
"""
import asyncio
import os
import sys
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from custom_components.thuiswatts import api  # noqa: E402


class Resp:
    def __init__(self, status, headers=None, stukken=(b'{"opdrachten": []}',)):
        self.status = status
        self.headers = headers or {}
        rest = list(stukken)

        async def readany():
            if rest and rest[0] is None:  # a server that went silent
                await asyncio.sleep(3600)
            if rest and rest[0] == "traag":  # a space that comes a moment later
                rest.pop(0)
                await asyncio.sleep(0.1)
            return rest.pop(0) if rest else b""

        self.content = NS(readany=readany)

    def __await__(self):
        yield from asyncio.sleep(0).__await__()
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return {"opdrachten": []}


async def _niets():
    return None


def beheerder():
    """A quiet stand-in for one of the managers beside the poll (samsung, eufy, calex, adres): nothing to report."""
    return NS(report=lambda: None, async_run=_niets, cancel=lambda: None)


def verbinding(statussen):
    c = object.__new__(api.Connection)
    c._goed()
    c._adem = False
    c._supervisor = c._bijwerken = c._herstel = None
    gezien = []

    async def geldig():
        return None

    c.session = NS(async_ensure_token_valid=geldig, token={"access_token": "x"})
    c._http = NS(post=lambda *a, **k: (gezien.append(k), Resp(statussen.pop(0)))[1])
    c.server, c.version, c.hass = "http://server", "0.3.3", None
    # every manager `_poll_once` and `async_run` ask; a new one in api.py belongs here (eufy was missing since 0.4.0)
    c.samsung, c.eufy, c.calex, c.adres, c.jeep = beheerder(), beheerder(), beheerder(), beheerder(), beheerder()

    async def niets():
        return []

    c.ontdekt = NS(report=niets, listen=lambda: (lambda: None), cancel=lambda: None)
    return c, gezien


async def main():
    api.build_report = lambda *a, **k: {}

    async def iconen(hass):
        return {}

    api.report_icons = iconen

    # _poll: 413 and 500 are a server status, 401 is a log-out
    for status, fout in ((413, api._ServerStatus), (500, api._ServerStatus), (422, api._ServerStatus), (401, api._LoggedOut)):
        c, _ = verbinding([status])
        try:
            await c._poll()
            raise AssertionError(f"{status}: no error")
        except fout:
            pass
    c, _ = verbinding([200])
    assert await c._poll() == []
    print("ok poll-status")

    # the loop: a 413 retries (no reauth), then a 401 stops with reauth
    c, gezien = verbinding([413, 413, 200, 401])
    reauth, wachten = [], []
    c.hass = NS(bus=NS(async_listen=lambda *a: (lambda: None)))
    c.entry = NS(async_on_unload=lambda f: None, async_create_background_task=lambda h, coro, n: coro.close(), async_start_reauth=lambda h: reauth.append(1), entry_id="e")
    c.switch_ready = asyncio.Event()
    c.switch_ready.set()
    c.remote_enabled, c._lezen, c._failing = True, False, False

    async def later(why):
        wachten.append(why)

    c._retry_later = later
    await asyncio.wait_for(c.async_run(), 5)
    assert wachten == ["status 413", "status 413"], wachten
    assert reauth == [1] and len(gezien) == 4, (reauth, gezien)
    print("ok lus: 413 probeert opnieuw, 401 vraagt opnieuw inloggen")

    # DIR-2132: after a failure the wait is short and grows, never past RETRY_DELAY; the next report tells the silence
    c, gezien = verbinding([200, 200])
    c._failing = False
    slapen = []
    echt = asyncio.sleep
    api.asyncio.sleep = lambda s: (slapen.append(s), echt(0))[1]
    try:
        for why in ("TimeoutError", "TimeoutError", "ClientOSError", "TimeoutError", "TimeoutError", "TimeoutError"):
            await api.Connection._retry_later(c, why)
    finally:
        api.asyncio.sleep = echt
    assert slapen == [2, 5, 10, 20, 20, 20], slapen
    assert max(slapen) == api.RETRY_DELAY
    c._laatst_goed -= 950
    await c._poll()
    stilte = gezien[0]["json"]["stilte"]
    assert stilte["n"] == 6 and stilte["fouten"] == {"TimeoutError": 5, "ClientOSError": 1} and stilte["s"] >= 950, stilte
    assert set(stilte) == {"s", "n", "fouten", "hing"}, "only kinds and counts"
    assert gezien[0]["json"]["adem"] is True
    await c._poll()
    assert "stilte" not in gezien[1]["json"], "told once, then over"
    # a server that breathes: its answer is read with a limit per piece; silent past it is AdemWeg, a timeout
    api.ADEM_READ_TIMEOUT = 0.2
    c, gezien = verbinding([])
    api.ADEM_BEWEZEN = 0.05
    antwoorden = [Resp(200, {"X-Thuiswatts-Adem": "5000"}, (b'{"opdrachten": [2]}',)), Resp(200, {"X-Thuiswatts-Adem": "5000"}, ("traag", b" ", b'{"opdrachten": [1]}')), Resp(200, {"X-Thuiswatts-Adem": "5000"}, (b" ", None))]
    c._http = NS(post=lambda *a, **k: (gezien.append(k), antwoorden.pop(0))[1])
    assert await c._poll() == [2] and not c._adem, "an answer that came at once proves nothing (a proxy may hold it back)"
    assert await c._poll() == [1] and c._adem, "an answer that came in over time: the spaces pass"
    try:
        await c._poll()
        raise AssertionError("a silent breathing server is not given up")
    except TimeoutError as err:
        assert type(err).__name__ == "AdemWeg"
    # a head that does not come while the last answer breathed: given up, and the next try waits the old way
    class Stil:
        def __await__(self):
            yield from asyncio.sleep(3600).__await__()
    c._http = NS(post=lambda *a, **k: Stil())
    try:
        await c._poll()
        raise AssertionError("a missing head is not given up")
    except TimeoutError as err:
        assert type(err).__name__ == "AdemWeg" and c._adem is False
    # an older server (no X-Thuiswatts-Adem): read as before, and the next head is not bounded
    c._http = NS(post=lambda *a, **k: Resp(200))
    assert await c._poll() == [] and c._adem is False
    print("ok stilte: kort opnieuw, oplopend tot 20 s; het volgende rapport zegt hoe lang en waarom")


asyncio.run(main())
