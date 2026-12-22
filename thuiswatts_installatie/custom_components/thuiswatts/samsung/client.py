"""Talk to one Samsung appliance over OCF (CoAP over DTLS), read-only.

Our own code (P8), built from what localthings (MIT) and SmartThings-Local (MIT) describe;
no foreign code runs. HA-free so it can be tested on its own.

Where the state lives (DIR-2274): /oic/res lists the OCF housekeeping only, not one resource
with appliance state; those are all in the collection /device/0, which is not advertised and
has to be asked for by name (SmartThings-Local docs/appliance-resources.md, "The two
enumeration surfaces are disjoint", measured on a dryer and an oven; localthings polls the
same collection; read 22-12-2026). Without that collection each resource is asked on its own.

What it does, and only this (DIR-2206: every Samsung household appliance, not just laundry,
and never a command):
  - open a DTLS session with our client certificate (certificate.build_context);
  - read the resource list /oic/res and the device /oic/d (name, model, device type);
  - read the collection /device/0 (every resource with its current value);
  - read a small set of resources every appliance type shares, with the REAL property
    names from localthings' fixtures (operating state, power, remote control, energy);
  - return one compact dict the app shows. It writes nothing.

The resource paths and property names below are VERIFIED against localthings' own device
fixtures (read 20-12-2026): /operational/state/vs/0 with x.com.samsung.da.state /
.progress / .remainingTime / .progressPercentage, /power/0 or /power/vs/0, /remotectrl/0
or /remotectrl/vs/0, /energy/consumption/vs/0, /information/vs/0. A real machine (Joost)
is still the proof that these units answer our certificate; the shapes themselves are read
from real dumps, not guessed.

control() (run/pause/stop) stays for DIR-2075 but is NOT part of DIR-2206's read-only
scope; it is unchanged behaviour, still gated by Smart Control and the server's allowlist.
"""

from __future__ import annotations

from collections.abc import Callable
import logging
from typing import Any

from OpenSSL import SSL

from . import cbor, coap
from .dtls import DtlsError, DtlsSession

_LOGGER = logging.getLogger(__name__)

# OCF well-known resources.
RES_LIST = "/oic/res"
RES_DEVICE = "/oic/d"

# The OCF device type (oic.d.*, or Samsung's x.com.st.*) mapped to a Dutch kind. Matched by
# word end so 'washeroperatingstate' never counts. Order: the first match wins.
KIND_BY_TYPE: tuple[tuple[str, str], ...] = (
    ("dryer", "droger"),
    ("washer", "wasmachine"),
    ("dishwasher", "vaatwasser"),
    ("airconditioner", "airco"),
    ("refrigerator", "koelkast"),
    ("oven", "oven"),
    ("range", "fornuis"),
    ("cooktop", "kookplaat"),
    ("microwave", "magnetron"),
    ("rangehood", "afzuigkap"),
    ("range_hood", "afzuigkap"),
    ("hood", "afzuigkap"),
    ("airpurifier", "luchtreiniger"),
    ("air_purifier", "luchtreiniger"),
    ("dehumidifier", "ontvochtiger"),
    ("robotcleaner", "stofzuiger"),
    ("robot_vacuum", "stofzuiger"),
    ("vacuum", "stofzuiger"),
    ("airdresser", "airdresser"),
    ("air_dresser", "airdresser"),
    ("waterpurifier", "waterzuiveraar"),
    ("water_purifier", "waterzuiveraar"),
    ("soundbar", "soundbar"),
    ("tv", "tv"),
    ("projector", "beamer"),
)

# Appliances whose cycle (state/phase/remaining) is worth showing; others only report power.
CYCLE_KINDS = frozenset({"wasmachine", "droger", "vaatwasser", "oven", "magnetron", "fornuis"})

# The collection with every resource that carries state: [{href, rep}] (DIR-2274).
BATCH_HREF = "/device/0"

# Generic resources we read when present, with their real property names.
OP_HREF = "/operational/state/vs/0"
POWER_HREFS = ("/power/0", "/power/vs/0")
REMOTE_HREFS = ("/remotectrl/0", "/remotectrl/vs/0")
ENERGY_HREF = "/energy/consumption/vs/0"
INFO_HREF = "/information/vs/0"

P_STATE = "x.com.samsung.da.state"
P_PROGRESS = "x.com.samsung.da.progress"
P_REMAIN = "x.com.samsung.da.remainingTime"
P_PCT = "x.com.samsung.da.progressPercentage"
P_POWER = "x.com.samsung.da.power"
P_REMOTE = "x.com.samsung.da.remoteControlEnabled"
P_INSTPOWER = "x.com.samsung.da.instantaneousPower"
P_CUMPOWER = "x.com.samsung.da.cumulativePower"
P_MODEL = "x.com.samsung.da.description"
P_MODELNUM = "x.com.samsung.da.modelNum"

# What the app may ask (DIR-2075; outside DIR-2206's read-only scope). Written to P_STATE.
ACTIONS = {"start": "Run", "pauze": "Pause", "stop": "Ready"}

# Appliance state words, from localthings' operational capability (_SAMSUNG_STATE_TO_OCF).
RUN_WORDS = {"run", "running"}
PAUSE_WORDS = {"pause", "paused"}
DONE_WORDS = {"finish", "finished", "end", "complete", "completed"}


class SamsungError(Exception):
    """Reading or controlling the appliance failed. `reason` is a short word for the report."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def kind_from_types(types: list[str]) -> str | None:
    """A Dutch appliance kind from OCF/Samsung resource types, or None."""
    low = [t.lower() for t in types]
    for needle, kind in KIND_BY_TYPE:
        if any(t == f"oic.d.{needle}" or t.endswith(f".{needle}") or t == needle for t in low):
            return kind
    return None


def _rep(payload: Any) -> dict[str, Any]:
    """The resource's properties: a live GET returns them flat or OCF-baseline; a device
    dump wraps them in 'rep'. Return the inner map either way."""
    if not isinstance(payload, dict):
        return {}
    rep = payload.get("rep")
    return rep if isinstance(rep, dict) else payload


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _word(value: Any) -> str | None:
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _minutes(value: Any) -> int | None:
    """Remaining time as whole minutes. 'HH:MM:SS' or 'MM:SS' or 'MM', or seconds/minutes int."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return max(0, round(value / 60)) if value > 180 else max(0, round(value))
    if isinstance(value, str):
        parts = value.strip().split(":")
        try:
            nums = [int(p) for p in parts]
        except ValueError:
            return None
        if len(nums) == 3:
            return nums[0] * 60 + nums[1] + (1 if nums[2] >= 30 else 0)
        if len(nums) == 2:
            return nums[0] * 60 + nums[1]
        if len(nums) == 1:
            return max(0, nums[0])
    return None


def _pct(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return max(0, min(100, round(value)))
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return max(0, min(100, int(value.strip())))
    return None


def _power_on(rep: dict[str, Any]) -> bool | None:
    """On/off from either the OCF 'value' bool or Samsung's 'On'/'Off' string."""
    if "value" in rep and isinstance(rep["value"], bool):
        return rep["value"]
    word = _word(rep.get(P_POWER))
    if word in ("on", "off"):
        return word == "on"
    return None


def _remote_on(rep: dict[str, Any]) -> bool | None:
    if "value" in rep and isinstance(rep["value"], bool):
        return rep["value"]
    word = _word(rep.get(P_REMOTE))
    if word in ("true", "false"):
        return word == "true"
    return None


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _links(payload: Any) -> list[dict[str, Any]]:
    """The links from an /oic/res answer: a list of devices each with a 'links' array, or a flat list."""
    out: list[dict[str, Any]] = []
    for item in (payload if isinstance(payload, list) else [payload]):
        if isinstance(item, dict) and isinstance(item.get("links"), list):
            out.extend(l for l in item["links"] if isinstance(l, dict))
        elif isinstance(item, dict):
            out.append(item)
    return out


def _num(value: Any) -> float | int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        s = value.strip()
        try:
            return int(s)
        except ValueError:
            try:
                return float(s)
            except ValueError:
                return None
    return None


class SamsungClient:
    """One appliance at host:port. Open, read, close. control() is the only write."""

    def __init__(self, host: str, port: int, context_factory: Callable[[], SSL.Context]) -> None:
        self.host = host
        self.port = port
        self._context_factory = context_factory
        self._session: DtlsSession | None = None
        self._hrefs: set[str] = set()
        self._batch: dict[str, dict[str, Any]] = {}  # href -> properties, from /device/0
        self.batch_note: str | None = None  # how /device/0 answered: a count, or why not
        self.device_type: str | None = None  # Dutch kind or None
        self._last: DtlsSession | None = None  # DIR-2207: kept after a failure, for trace()
        self.step: str | None = None

    async def __aenter__(self) -> SamsungClient:
        await self.connect()
        return self

    async def __aexit__(self, *_: Any) -> None:
        self.close()

    async def connect(self) -> None:
        session = DtlsSession(self.host, self.port, self._context_factory())
        self._last = session
        self.step = "handdruk"
        try:
            await session.connect()
        except DtlsError as err:
            raise SamsungError(err.reason, err.detail) from err
        self._session = session

    def trace(self) -> dict[str, Any]:
        """Where the last read stopped (DIR-2207): 'st' is handdruk or the CoAP path, plus the
        session's own trace. Empty before any connect."""
        if self._last is None:
            return {}
        return {"st": self.step, **self._last.trace()}

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None

    async def _get(self, path: str) -> Any:
        if self._session is None or self._session.closed:
            raise SamsungError("closed", "no session")
        self.step = path
        try:
            answer = await self._session.get(path)
        except DtlsError as err:
            raise SamsungError(err.reason, err.detail) from err
        if answer.klass != 2:
            raise SamsungError("refused", f"{path} -> {answer.code_text}")
        try:
            return cbor.loads(answer.payload)
        except cbor.CborError as err:
            raise SamsungError("payload", str(err)[:80]) from err

    async def read_batch(self) -> None:
        """GET /device/0 into href -> properties. A model without it leaves this empty."""
        try:
            payload = await self._get(BATCH_HREF)
        except SamsungError as err:
            self.batch_note = err.detail.rsplit(" ", 1)[-1] if err.reason == "refused" else err.reason
            return
        out: dict[str, dict[str, Any]] = {}
        for item in payload if isinstance(payload, list) else []:
            if not isinstance(item, dict):
                continue
            href, rep = item.get("href"), item.get("rep")
            # a rep that only repeats its href is "not fetched yet", so ask that one directly
            if isinstance(href, str) and isinstance(rep, dict) and set(rep) != {"href"}:
                out[href] = rep
        self._batch = out
        self.batch_note = str(len(out))

    async def _try(self, href: str) -> dict[str, Any] | None:
        """One resource that may be absent on this model: from /device/0, else asked on its
        own (never gated on /oic/res, which lists none of these). None when it is not there."""
        if href in self._batch:
            return self._batch[href]
        try:
            return _rep(await self._get(href))
        except SamsungError:
            return None

    async def discover_resources(self) -> None:
        """Read /oic/res: remember which hrefs exist and the device type from the link types."""
        payload = await self._get(RES_LIST)
        types: list[str] = []
        for link in _links(payload):
            href = link.get("href") or link.get("anchor")
            if isinstance(href, str):
                self._hrefs.add(href)
            types += _as_list(link.get("rt"))
        for item in (payload if isinstance(payload, list) else [payload]):
            if isinstance(item, dict):
                types += _as_list(item.get("rt"))
        self.device_type = self.device_type or kind_from_types(types)

    async def device_info(self) -> dict[str, Any]:
        """/oic/d: uuid, name, and the device type if present there."""
        payload = await self._get(RES_DEVICE)
        info = payload if isinstance(payload, dict) else {}
        self.device_type = kind_from_types(_as_list(info.get("rt"))) or self.device_type
        return {
            "di": _str(info.get("di") or info.get("piid")),
            "naam": _str(info.get("n") or info.get("name")),
        }

    async def read(self) -> dict[str, Any]:
        """Everything the app shows for this appliance: type, name, model, on/off, and —
        for appliances with a cycle — state, phase, remaining time, remote control."""
        if not self._hrefs:
            await self.discover_resources()
        info = await self.device_info()
        await self.read_batch()
        out: dict[str, Any] = {"status": "gekoppeld", "kind": self.device_type, **info}

        out["aan"] = await self._power()

        info_rep = await self._try(INFO_HREF)
        if info_rep:
            out["model"] = _str(info_rep.get(P_MODEL)) or _str(info_rep.get(P_MODELNUM)) or out.get("model")
            # The board family before the first '|' ("DA_WM_TP2_20_COMMON"): Home Assistant's SmartThings
            # integration names the same appliance's model exactly so (model_number.split("|")[0]), so the app
            # can tell one machine seen both ways from two machines (DIR-2206).
            num = _str(info_rep.get(P_MODELNUM))
            if num and num.split("|")[0].strip():
                out["mn"] = num.split("|")[0].strip()[:40]

        energy = await self._try(ENERGY_HREF)
        if energy is not None:
            inst = energy.get(P_INSTPOWER)
            # '-500' is localthings' sentinel for "no live reading".
            out["watt"] = None if str(inst).strip() in ("-500", "", "None") else _num(inst)
            out["wh"] = _num(energy.get(P_CUMPOWER))

        if self.device_type in CYCLE_KINDS or OP_HREF in self._batch:
            out.update(await self._cycle())
        out["bron"] = f"d0 {self.batch_note} res {len(self._hrefs)}"
        return out

    async def _power(self) -> bool | None:
        for href in POWER_HREFS:
            rep = await self._try(href)
            if rep is not None:
                on = _power_on(rep)
                if on is not None:
                    return on
        return None

    async def _remote(self) -> bool | None:
        for href in REMOTE_HREFS:
            rep = await self._try(href)
            if rep is not None:
                on = _remote_on(rep)
                if on is not None:
                    return on
        return None

    async def _cycle(self) -> dict[str, Any]:
        """The operating-state resource of a laundry/dishwasher/oven: state, phase, time left."""
        rep = await self._try(OP_HREF)
        if rep is None:
            return {}
        state = _word(rep.get(P_STATE))
        progress = _word(rep.get(P_PROGRESS))
        remaining = _minutes(rep.get(P_REMAIN))
        running = state in RUN_WORDS
        paused = state in PAUSE_WORDS
        finished = (progress in DONE_WORDS) or (state in DONE_WORDS)
        # A stale remainingTime lingers when idle; only trust it while running or paused.
        if not (running or paused):
            remaining = 0 if remaining is not None else None
        return {
            "draait": running,
            "gepauzeerd": paused,
            "klaar": bool(finished),
            "fase": _str(rep.get(P_PROGRESS)) or _str(rep.get(P_STATE)),
            "resterend_min": remaining,
            "voortgang": _pct(rep.get(P_PCT)),
            "afstand": await self._remote(),
        }

    async def control(self, action: str) -> dict[str, Any]:
        """Write Run / Pause / Ready to the operating-state resource (DIR-2075). Only these three.
        Refuses when Smart Control is known off. `reason` of the error says why, in the words
        the server turns into a sentence for the resident (DIR-2274)."""
        if action not in ACTIONS:
            raise SamsungError("geweigerd", f"action {action!r} not allowed")
        if await self._try(OP_HREF) is None:
            raise SamsungError("geen_stand", "no operating resource")
        if action != "stop" and (await self._remote()) is False:
            raise SamsungError("smart_control_uit", "smart control off")
        body = cbor.dumps({P_STATE: ACTIONS[action]})
        if self._session is None or self._session.closed:
            raise SamsungError("closed", "no session")
        try:
            answer = await self._session.post(OP_HREF, body, options=[(coap.CONTENT_FORMAT, coap.CBOR)])
        except DtlsError as err:
            raise SamsungError(err.reason, err.detail) from err
        if answer.klass != 2:
            raise SamsungError("machine_weigert", f"{answer.code_text}")
        return await self._cycle()
