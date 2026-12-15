"""Talk to one Samsung washing machine or dryer over OCF (CoAP over DTLS).

Our own code (P8), built from what localthings (MIT) and SmartThings-Local (MIT)
describe; no foreign code runs. HA-free so it can be tested on its own.

What it does, and only this:
  - open a DTLS session with our client certificate (certificate.build_context);
  - read the resource list /oic/res and the device /oic/d (name, model, type);
  - read the operating-state resource (machine state, job phase, remaining time);
  - on request, write run / pause / stop to that resource, and nothing else.

The exact property names of Samsung's operating-state resource are INFERRED from
the two projects' docs and proven here only against our own fake appliance; a real
machine (Joost) confirms or corrects them. The mapping lives in one place (_read_state)
so a correction is a one-line change. We never read a backup, a key or a PSK, never
onboard or reset the machine, and never touch any resource but the operating state.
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

# A resource is a washer/dryer operating state if one of its resource types says so.
# Samsung maps its SmartThings capabilities to x.com.st.* / x.com.samsung.da.* types.
OPERATING_RT = ("operatingstate", "operational")
REMOTE_RT = ("remotecontrol", "remotecontrolstatus", "x.com.samsung.da.remote")


def _kind_from_types(types: list[str]) -> str | None:
    """'wasmachine' or 'droger' from OCF resource types. Matches the device type
    (oic.d.washer, …washer) by word end, so 'washeroperatingstate' never counts."""
    for rt in types:
        low = rt.lower()
        if low == "oic.d.dryer" or low.endswith(".dryer") or low == "dryer":
            return "droger"
    for rt in types:
        low = rt.lower()
        if low == "oic.d.washer" or low.endswith(".washer") or low == "washer":
            return "wasmachine"
    return None

# Property names we try, in order, for each field (INFERRED; corrected by a real machine).
KEYS_MACHINE = ("machineState", "x.com.st.machineState", "washerOperatingState", "state")
KEYS_JOB = ("washerJobState", "dryerJobState", "jobState", "x.com.st.jobState")
KEYS_REMAIN = ("remainingTime", "x.com.samsung.da.remainingTime", "remaining")
KEYS_DONE_TIME = ("completionTime", "x.com.st.completionTime", "endTime")
KEYS_PROGRESS = ("progress", "progressPercentage", "x.com.samsung.da.progress")
KEYS_REMOTE = ("remoteControlEnabled", "x.com.samsung.da.remoteControlEnabled", "enabled")

# What the app may ask, mapped to the machine-state value we write. Nothing else is writable.
ACTIONS = {"start": "run", "pauze": "pause", "stop": "stop"}


class SamsungError(Exception):
    """Reading or controlling the appliance failed. `reason` is a short word for the report."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def _first(payload: Any, keys: tuple[str, ...]) -> Any:
    """The first of `keys` present in a (possibly nested) OCF CBOR map."""
    if not isinstance(payload, dict):
        return None
    for key in keys:
        if key in payload:
            return payload[key]
    # OCF often wraps the value under a "value"/"rt"/"if" envelope or a nested property map.
    for value in payload.values():
        if isinstance(value, dict):
            found = _first(value, keys)
            if found is not None:
                return found
    return None


def _minutes(value: Any) -> int | None:
    """Remaining time as whole minutes. Accepts seconds (int), "HH:MM:SS" or "MM" strings."""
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
            return nums[0] * 60 + nums[1] if nums[0] > 24 else nums[0] * 60 + nums[1]
        if len(nums) == 1:
            return max(0, nums[0])
    return None


RUN_WORDS = {"run", "running", "on", "start", "started", "wash", "active"}
PAUSE_WORDS = {"pause", "paused", "hold"}
STOP_WORDS = {"stop", "stopped", "off", "ready", "none", "idle", "standby"}
DONE_WORDS = {"finish", "finished", "complete", "completed", "end", "done"}


class SamsungClient:
    """One appliance at host:port. Open, read, optionally control, close."""

    def __init__(self, host: str, port: int, context_factory: Callable[[], SSL.Context]) -> None:
        self.host = host
        self.port = port
        self._context_factory = context_factory
        self._session: DtlsSession | None = None
        self._operating_href: str | None = None
        self._remote_href: str | None = None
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

    async def _get(self, path: str, queries: tuple[str, ...] = ()) -> Any:
        if self._session is None or self._session.closed:
            raise SamsungError("closed", "no session")
        try:
            answer = await self._session.get(path, queries)
        except DtlsError as err:
            raise SamsungError(err.reason, err.detail) from err
        if answer.klass != 2:
            raise SamsungError("refused", f"{path} -> {answer.code_text}")
        try:
            return cbor.loads(answer.payload)
        except cbor.CborError as err:
            raise SamsungError("payload", str(err)[:80]) from err

    async def discover_resources(self) -> list[dict[str, Any]]:
        """The resource list: [{href, rt:[...], if:[...]}]. Finds the operating-state href."""
        payload = await self._get(RES_LIST)
        links = _links(payload)
        all_types: list[str] = _as_list(payload.get("rt")) if isinstance(payload, dict) else []
        for item in (payload if isinstance(payload, list) else [payload]):
            if isinstance(item, dict):
                all_types += _as_list(item.get("rt"))
        for link in links:
            href = link.get("href") or link.get("anchor")
            rts = _as_list(link.get("rt"))
            all_types += rts
            text = " ".join(rts).lower()
            if href and any(n in text for n in OPERATING_RT):
                self._operating_href = href
            if href and any(n in text for n in REMOTE_RT):
                self._remote_href = href
        self.device_type = self.device_type or _kind_from_types(all_types)
        return links

    async def device_info(self) -> dict[str, Any]:
        """/oic/d: the device uuid, name and model. The device type too, if present."""
        payload = await self._get(RES_DEVICE)
        info = payload if isinstance(payload, dict) else {}
        self.device_type = _kind_from_types(_as_list(info.get("rt"))) or self.device_type
        return {
            "di": _text(info.get("di") or info.get("piid")),
            "naam": _text(info.get("n") or info.get("name")),
            "model": _text(info.get("dmno") or info.get("mnmo") or info.get("model")),
        }

    async def read(self) -> dict[str, Any]:
        """Everything the app shows for this machine: status, phase, remaining, done, remote control."""
        if self._operating_href is None:
            await self.discover_resources()
        info = await self.device_info()
        if self._operating_href is None:
            return {"status": "onbereikbaar", "reden": "no operating resource", **info}
        state = await self._read_state(self._operating_href)
        remote = await self._read_remote()
        return {"status": "gekoppeld", **info, **state, "afstand": remote}

    async def _read_state(self, href: str) -> dict[str, Any]:
        """Map the operating-state resource to our fields. The one place to correct for a real machine."""
        payload = await self._get(href)
        machine = _word(_first(payload, KEYS_MACHINE))
        job = _word(_first(payload, KEYS_JOB))
        remaining = _minutes(_first(payload, KEYS_REMAIN))
        if remaining is None:
            remaining = _minutes(_first(payload, KEYS_DONE_TIME))
        progress = _first(payload, KEYS_PROGRESS)
        draait = machine in RUN_WORDS or job in RUN_WORDS
        gepauzeerd = machine in PAUSE_WORDS
        klaar = job in DONE_WORDS or (machine in STOP_WORDS and job in DONE_WORDS)
        fase = job or machine
        return {
            "draait": draait,
            "gepauzeerd": gepauzeerd,
            "klaar": bool(klaar),
            "fase": _text(fase),
            "resterend_min": remaining,
            "voortgang": progress if isinstance(progress, (int, float)) and not isinstance(progress, bool) else None,
        }

    async def _read_remote(self) -> bool | None:
        """Is Smart Control (remote control) on? None when the machine does not say."""
        if self._remote_href is None:
            return None
        try:
            payload = await self._get(self._remote_href)
        except SamsungError:
            return None
        value = _first(payload, KEYS_REMOTE)
        return bool(value) if isinstance(value, bool) else None

    async def control(self, action: str) -> dict[str, Any]:
        """Write run / pause / stop to the operating-state resource. Only these three.

        Refuses when Smart Control is known to be off; otherwise writes and reads back.
        The caller has already checked the allowlist; this is the second guard.
        """
        if action not in ACTIONS:
            raise SamsungError("geweigerd", f"action {action!r} not allowed")
        if self._operating_href is None:
            await self.discover_resources()
        if self._operating_href is None:
            raise SamsungError("onbereikbaar", "no operating resource")
        if (await self._read_remote()) is False:
            raise SamsungError("geweigerd", "smart control off")
        body = cbor.dumps({KEYS_MACHINE[0]: ACTIONS[action]})
        if self._session is None or self._session.closed:
            raise SamsungError("closed", "no session")
        try:
            answer = await self._session.post(
                self._operating_href, body, options=[(coap.CONTENT_FORMAT, coap.CBOR)]
            )
        except DtlsError as err:
            raise SamsungError(err.reason, err.detail) from err
        if answer.klass != 2:
            raise SamsungError("geweigerd", f"{answer.code_text}")
        return await self._read_state(self._operating_href)


def _links(payload: Any) -> list[dict[str, Any]]:
    """The links from an /oic/res answer: a list of devices each with a 'links' array, or a flat list."""
    out: list[dict[str, Any]] = []
    items = payload if isinstance(payload, list) else [payload]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("links"), list):
            out.extend(l for l in item["links"] if isinstance(l, dict))
        elif isinstance(item, dict):
            out.append(item)
    return out


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _word(value: Any) -> str | None:
    return value.strip().lower() if isinstance(value, str) and value.strip() else None
