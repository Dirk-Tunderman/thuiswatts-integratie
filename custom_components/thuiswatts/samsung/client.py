"""Talk to one Samsung washing machine or dryer over OCF (CoAP over DTLS).

Our own code (P8), built from what localthings (MIT) and SmartThings-Local (MIT)
describe; no foreign code runs. HA-free so it can be tested on its own.

The resources and property names are Samsung's own (DIR-2075-13), as they stand in
localthings' recordings of real machines (tests/fixtures/washer_wa8000t_device.json,
washer_ww90dg6u25le_device.json, dryer_dv90db7845geu4_device.json; read 17-12-2026)
and in its capability code (registry/capabilities/operational.py, common.py, laundry.py).
Each resource is read on its own href, like localthings' per-href mode; a machine that
lacks an optional one answers 4.04 and that field stays empty.

What it does, and only this:
  - open a DTLS session with our client certificate (certificate.build_context);
  - read the device (/oic/d) and the laundry resources below;
  - on request: start (Run), pause (Pause) or stop (Ready) on /operational/state/vs/0,
    and power on or off only where the machine itself says remote power is allowed
    (/wm/setinfo/vs/0 isModelSettingPowerOnOff). Nothing else is ever written.
We never read a backup, a key or a PSK, never onboard or reset the machine.
"""

from __future__ import annotations

from collections.abc import Callable
import logging
from typing import Any

from OpenSSL import SSL

from . import cbor, coap
from .dtls import DtlsError, DtlsSession
from .programmas import PROGRAMMAS

_LOGGER = logging.getLogger(__name__)

# OCF well-known resource.
RES_DEVICE = "/oic/d"

# Samsung's laundry resources (the vendor "vs" ones; the generic OCF twin first where one exists).
DA = "x.com.samsung.da."
RES_STATE = "/operational/state/vs/0"      # state Ready|Run|Pause|End|Stop, progress, remainingTime, progressPercentage
RES_REMOTE = ("/remotectrl/0", "/remotectrl/vs/0")  # Smart Control: value (bool) | remoteControlEnabled ("true"/"false")
RES_POWER = ("/power/0", "/power/vs/0")    # value (bool) | power ("On"/"Off")
RES_SETINFO = "/wm/setinfo/vs/0"           # isModelSettingPowerOnOff, modelCode
RES_COURSE = "/course/vs/0"                # options: [..., "Course_1B", ...]
RES_TABLE = {"wasmachine": "/st/washercourse/vs/0", "droger": "/st/dryercourse/vs/0"}  # courseTable "Table_02"
RES_ENERGY = "/energy/consumption/vs/0"    # instantaneousPower (W, "-500" = no reading), cumulativePower (Wh)
RES_ALARMS = "/alarms/vs/0"                # items[]: code, state ("Deleted" when cleared)
RES_KIDSLOCK = ("/kidslock/0", "/kidslock/vs/0")
RES_INFO = "/information/vs/0"             # description "DA_WM_TP2_20_COMMON_WA8000T/DC92-..."

# What the app may ask, mapped to what we write. Nothing else is writable.
STATE_WRITES = {"start": "Run", "pauze": "Pause", "stop": "Ready"}
POWER_WRITES = {"aan": True, "uit": False}
ACTIONS = frozenset(STATE_WRITES) | frozenset(POWER_WRITES)
# Stop may go without Smart Control (localthings STOP_BUTTON needs_remote_control=False); start and pause not.
NEEDS_SMART_CONTROL = frozenset({"start", "pauze"})

ACTIVE = {"run", "running"}
PAUSED = {"pause", "paused"}


def _kind_from_types(types: list[str]) -> str | None:
    """'wasmachine' or 'droger' from OCF resource types (oic.d.washer, oic.d.dryer). Matches by
    word end, so a property type that merely contains 'washer' never counts."""
    for rt in types:
        low = rt.lower()
        if low == "oic.d.dryer" or low.endswith(".dryer") or low == "dryer":
            return "droger"
    for rt in types:
        low = rt.lower()
        if low == "oic.d.washer" or low.endswith(".washer") or low == "washer":
            return "wasmachine"
    return None


class SamsungError(Exception):
    """Reading or controlling the appliance failed. `reason` is a short word for the report."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def _minutes(value: Any) -> int | None:
    """Samsung's remainingTime "HH:MM:SS" as whole minutes, rounded up (like localthings)."""
    if not isinstance(value, str):
        return None
    try:
        nums = [int(p) for p in value.strip().split(":")]
    except ValueError:
        return None
    if len(nums) != 3 or min(nums) < 0:
        return None
    seconds = nums[0] * 3600 + nums[1] * 60 + nums[2]
    return -(-seconds // 60)


def _int(value: Any) -> int | None:
    """An int from Samsung's string numbers ("121100", "1"); None for anything else."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(float(value.strip()))
        except ValueError:
            return None
    return None


def _flag(value: Any) -> bool | None:
    """Samsung writes booleans as "true"/"false" strings on the vs resources, real bools on the generic ones."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def _word(value: Any) -> str | None:
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _model(device: dict[str, Any], setinfo: dict[str, Any], info: dict[str, Any]) -> str | None:
    """The model: /oic/d first, then setinfo's modelCode "M(..),W(DV90DB7845GEU4)", then the board
    description "DA_WM_TP2_20_COMMON_WA8000T/DC92-..." -> "WA8000T"."""
    model = _text(device.get("dmno") or device.get("mnmo") or device.get("model"))
    if model:
        return model
    code = setinfo.get(DA + "modelCode")
    if isinstance(code, str):
        for part in code.split(","):
            part = part.strip()
            inner = part[2:-1] if len(part) > 3 and part[1] == "(" and part.endswith(")") else ""
            if inner and inner.lower() != "none":
                return inner[:40]
    desc = info.get(DA + "description")
    if isinstance(desc, str) and "_COMMON_" in desc:
        return desc.split("_COMMON_", 1)[1].split("/", 1)[0][:40] or None
    return None


def _course(course: dict[str, Any], table: dict[str, Any], kind: str | None) -> str | None:
    """The current programme's Dutch name, from "Course_<hex>" and the board's course table."""
    options = course.get(DA + "options")
    code = None
    if isinstance(options, list):
        code = next((o[7:].lower() for o in options if isinstance(o, str) and o.startswith("Course_")), None)
    tab = table.get(DA + "st.courseTable")
    if not code or not kind or not isinstance(tab, str):
        return None
    return PROGRAMMAS.get(f"{kind}:{tab}", {}).get(code)


def _alarms(rep: dict[str, Any]) -> list[str]:
    """Active alarm codes: skip rows Samsung keeps as Deleted and '<Name>_OFF' placeholders
    (localthings common._active_alarm_codes)."""
    items = rep.get(DA + "items")
    if not isinstance(items, list):
        return []
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        code = item.get(DA + "code")
        state = str(item.get(DA + "state", "")).lower()
        if isinstance(code, str) and code and state not in ("deleted", "none") and not code.lower().endswith("_off"):
            out.append(code[:40])
    return out[:3]


def _power_allowed(setinfo: dict[str, Any] | None) -> bool:
    """Remote power on/off, as the machine itself declares it: allowed unless isModelSettingPowerOnOff
    is "false" (localthings common.model_allows_power_on_off). Most laundry boards say "false"."""
    if setinfo is None:
        return True
    flag = setinfo.get(DA + "isModelSettingPowerOnOff")
    return flag is None or str(flag).lower() != "false"


def map_state(rep: dict[str, Any]) -> dict[str, Any]:
    """The operating state as our fields. Firmware keeps state Run after progress reaches Finish, freezes
    remainingTime at 00:01:00 after a cycle and reloads the whole course time when idle: only a running or
    paused cycle has time left (localthings operational._completion_minutes, _is_active)."""
    state = _word(rep.get(DA + "state"))
    progress = _word(rep.get(DA + "progress"))
    finished = progress == "finish" or state == "end"
    running = state in ACTIVE and not finished
    paused = state in PAUSED
    remaining = _minutes(rep.get(DA + "remainingTime")) if (running or paused) else (0 if state else None)
    pct = _int(rep.get(DA + "progressPercentage"))
    return {
        "staat": state,
        "draait": running,
        "gepauzeerd": paused,
        "klaar": finished,
        "fase": progress if progress and progress != "none" and (running or paused) else None,
        "resterend_min": remaining,
        "voortgang": pct if (running or paused) and pct is not None and 0 <= pct <= 100 else (100 if finished else None),
    }


class SamsungClient:
    """One appliance at host:port. Open, read, optionally control, close."""

    def __init__(self, host: str, port: int, context_factory: Callable[[], SSL.Context]) -> None:
        self.host = host
        self.port = port
        self._context_factory = context_factory
        self._session: DtlsSession | None = None
        self.device_type: str | None = None  # "wasmachine" | "droger" | None

    async def __aenter__(self) -> SamsungClient:
        await self.connect()
        return self

    async def __aexit__(self, *_: Any) -> None:
        self.close()

    async def connect(self) -> None:
        session = DtlsSession(self.host, self.port, self._context_factory())
        try:
            await session.connect()
        except DtlsError as err:
            raise SamsungError(err.reason, err.detail) from err
        self._session = session

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None

    async def _get(self, path: str) -> Any:
        if self._session is None or self._session.closed:
            raise SamsungError("closed", "no session")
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

    async def _maybe(self, *paths: str) -> tuple[str | None, dict[str, Any] | None]:
        """The first of `paths` the machine has (href, rep), or (None, None). Only a refusal (4.xx) or an
        unreadable answer means 'not on this machine'; a lost session or a timeout is raised, so a half
        read never looks complete."""
        for path in paths:
            try:
                rep = await self._get(path)
            except SamsungError as err:
                if err.reason in ("refused", "payload"):
                    continue
                raise
            if isinstance(rep, dict):
                return path, rep
        return None, None

    async def device_info(self) -> dict[str, Any]:
        """/oic/d: the device uuid, name and type (oic.d.washer / oic.d.dryer)."""
        _, info = await self._maybe(RES_DEVICE)
        info = info or {}
        self.device_type = _kind_from_types(_as_list(info.get("rt"))) or self.device_type
        return info

    async def read(self) -> dict[str, Any]:
        """Everything the app shows for this machine."""
        device = await self.device_info()
        di, naam = _text(device.get("di") or device.get("piid")), _text(device.get("n") or device.get("name"))
        _, state = await self._maybe(RES_STATE)
        if state is None:
            return {"status": "onbereikbaar", "reden": "no operating resource", "di": di, "naam": naam, "model": None}
        if self.device_type is None:  # a dryer's phases are Drying/Cooling
            phases = " ".join(str(p) for p in state.get(DA + "supportedProgress") or []).lower()
            self.device_type = "droger" if "drying" in phases else "wasmachine" if "wash" in phases else None
        remote_href, remote = await self._maybe(*RES_REMOTE)
        power_href, power = await self._maybe(*RES_POWER)
        _, setinfo = await self._maybe(RES_SETINFO)
        _, course = await self._maybe(RES_COURSE)
        table = (await self._maybe(RES_TABLE[self.device_type]))[1] if self.device_type else None
        _, energy = await self._maybe(RES_ENERGY)
        _, alarms = await self._maybe(RES_ALARMS)
        kl_href, kidslock = await self._maybe(*RES_KIDSLOCK)
        _, info = await self._maybe(RES_INFO)
        watt = _int((energy or {}).get(DA + "instantaneousPower"))
        return {
            "status": "gekoppeld",
            "di": di,
            "naam": naam,
            "model": _model(device, setinfo or {}, info or {}),
            **map_state(state),
            "afstand": _remote_value(remote_href, remote),
            "aan": _power_value(power_href, power),
            "aan_uit": power is not None and _power_allowed(setinfo),
            "programma": _course(course or {}, table or {}, self.device_type),
            "watt": watt if watt is not None and 0 <= watt < 20000 else None,  # "-500": no reading
            "wh": _int((energy or {}).get(DA + "cumulativePower")),
            "storing": _alarms(alarms or {}),
            "kinderslot": _kidslock_value(kl_href, kidslock),
        }

    async def control(self, action: str) -> dict[str, Any]:
        """Start, pause or stop the cycle, or power on/off where the machine allows it. Only these.

        Start and pause need Smart Control on; stop goes without (localthings: the machine takes or
        ignores it, the read-back says). Power only where /wm/setinfo/vs/0 allows it. The caller has
        checked the allowlist already; this is the second guard. After a write the machine may close the
        session (SmartThings-Local README), so the read-back opens a new one when needed.
        """
        if action not in ACTIONS:
            raise SamsungError("geweigerd", f"action {action!r} not allowed")
        remote_href, remote = await self._maybe(*RES_REMOTE)
        if action in NEEDS_SMART_CONTROL and _remote_value(remote_href, remote) is False:
            raise SamsungError("geweigerd", "smart control off")
        if action in POWER_WRITES:
            _, setinfo = await self._maybe(RES_SETINFO)
            href, _power = await self._maybe(*RES_POWER)
            if href is None or not _power_allowed(setinfo):
                raise SamsungError("geweigerd", "remote power not allowed by this model")
            want = POWER_WRITES[action]
            body = {"value": want} if href == RES_POWER[0] else {DA + "power": "On" if want else "Off"}
            await self._post(href, body)
            _, after = await self._reread(href)
            if _power_value(href, after) is not want:
                raise SamsungError("geweigerd", "the machine did not take it")
            return {"aan": want}
        await self._post(RES_STATE, {DA + "state": STATE_WRITES[action]})
        _, after = await self._reread(RES_STATE)
        return map_state(after or {})

    async def _post(self, href: str, body: dict[str, Any]) -> None:
        if self._session is None or self._session.closed:
            raise SamsungError("closed", "no session")
        try:
            answer = await self._session.post(href, cbor.dumps(body), options=[(coap.CONTENT_FORMAT, coap.CBOR)])
        except DtlsError as err:
            raise SamsungError(err.reason, err.detail) from err
        if answer.klass != 2:
            raise SamsungError("geweigerd", f"{answer.code_text}")

    async def _reread(self, href: str) -> tuple[str | None, dict[str, Any] | None]:
        try:
            return await self._maybe(href)
        except SamsungError:
            self.close()
            await self.connect()
            return await self._maybe(href)


def _remote_value(href: str | None, rep: dict[str, Any] | None) -> bool | None:
    """Is Smart Control on? None when the machine has no such resource."""
    if rep is None:
        return None
    return _flag(rep.get("value")) if href == RES_REMOTE[0] else _flag(rep.get(DA + "remoteControlEnabled"))


def _power_value(href: str | None, rep: dict[str, Any] | None) -> bool | None:
    if rep is None:
        return None
    if href == RES_POWER[0]:
        return _flag(rep.get("value"))
    word = _word(rep.get(DA + "power"))
    return None if word is None else word == "on"


def _kidslock_value(href: str | None, rep: dict[str, Any] | None) -> bool | None:
    """Kids lock on? The generic resource is a bool; the vendor one says Ready when unlocked (fixtures),
    Locked/Lock when on (INFERRED)."""
    if rep is None:
        return None
    if href == RES_KIDSLOCK[0]:
        return _flag(rep.get("value"))
    word = _word(rep.get(DA + "kidsLock"))
    return None if word is None else word in ("lock", "locked", "on")


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []
