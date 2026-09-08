"""Classification boundary: no packet bytes are retained or exported here.

The tracker serializes lifecycle calls. Native initialization additionally uses
one process-wide lock as required by nDPI. Only this module knows the shim ABI.
"""

from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Lock
from typing import Protocol


@dataclass(frozen=True, slots=True)
class Classification:
    engine: str = "disabled"
    version: str | None = None
    master_protocol: str | None = None
    application_protocol: str | None = None
    category: str | None = None
    confidence: str | None = None
    master_id: int = 0
    application_id: int = 0
    category_id: int = 0
    confidence_id: int = 0
    state: str = "disabled"
    finalized: bool = False
    finalization_reason: str | None = None


class Classifier(Protocol):
    def observe(
        self, flow_id: int, packet: bytes, timestamp: float
    ) -> Classification: ...
    def finalize(self, flow_id: int, reason: str) -> Classification: ...
    def status(self) -> dict: ...
    def close(self) -> None: ...


class DisabledClassifier:
    def observe(self, flow_id: int, packet: bytes, timestamp: float) -> Classification:
        return Classification()

    def finalize(self, flow_id: int, reason: str) -> Classification:
        return Classification(finalized=True, finalization_reason=reason)

    def status(self) -> dict:
        return {"enabled": False, "backend": "disabled", "healthy": True}

    def close(self) -> None:
        pass


class _Result(C.Structure):
    _fields_ = [
        (name, C.c_uint)
        for name in ("master", "application", "category", "confidence", "state")
    ]


_INIT_LOCK = Lock()


class NdpiClassifier:
    """One module and bounded native states, with explicit deterministic cleanup.

    Completed results belong to FlowState, never this backend. A state freed
    early is identified by the tracker via Classification.finalized.
    """

    def __init__(
        self, library: Path, max_flows: int = 4096, max_packets: int = 64
    ) -> None:
        self._states: dict[int, tuple[int, int]] = {}
        self._module = None
        self._lib = None
        self.max_flows = max_flows
        self.max_packets = max_packets
        self.version = None
        self.error = None
        self.packets = self.failures = self.capacity_skips = 0
        self.classified = self.unclassified = 0
        self.flow_size = 0
        try:
            lib = C.CDLL(str(library))
            signatures = {
                "abi": (C.c_int, []),
                "version": (C.c_char_p, []),
                "flow_size": (C.c_uint, []),
                "open": (C.c_void_p, []),
                "close": (None, [C.c_void_p]),
                "flow_new": (C.c_void_p, []),
                "flow_free": (None, [C.c_void_p]),
                "packet": (
                    C.c_int,
                    [
                        C.c_void_p,
                        C.c_void_p,
                        C.c_char_p,
                        C.c_uint,
                        C.c_ulonglong,
                        C.POINTER(_Result),
                    ],
                ),
                "finish": (None, [C.c_void_p, C.c_void_p, C.POINTER(_Result)]),
                "name": (C.c_char_p, [C.c_void_p, C.c_uint, C.c_uint]),
            }
            for name, (restype, args) in signatures.items():
                fn = getattr(lib, "dcnmc_" + name)
                fn.restype, fn.argtypes = restype, args
            if lib.dcnmc_abi() != 1:
                raise RuntimeError("unsupported shim ABI")
            self.version = lib.dcnmc_version().decode("ascii")
            if not self.version.startswith("5.0"):
                raise RuntimeError("requires nDPI 5.0")
            self._lib = lib
            with _INIT_LOCK:
                self._module = lib.dcnmc_open()
            if not self._module:
                raise RuntimeError("nDPI initialization or API/struct check failed")
            self.flow_size = lib.dcnmc_flow_size()
        except (OSError, AttributeError, RuntimeError, UnicodeError) as exc:
            # Do not export exception messages that could include input content.
            self.error = (
                f"{type(exc).__name__}: native backend unavailable or incompatible"
            )

    def _empty(self, state: str, reason: str) -> Classification:
        return Classification(
            engine="ndpi",
            version=self.version,
            state=state,
            finalized=True,
            finalization_reason=reason,
        )

    def _result(self, result: _Result) -> Classification:
        def name(kind: int, value: int) -> str | None:
            if value == 0 and kind != 2:
                return None
            raw = self._lib.dcnmc_name(self._module, kind, value)
            return raw.decode("utf-8", errors="replace") if raw else None

        return Classification(
            engine="ndpi",
            version=self.version,
            master_protocol=name(0, result.master),
            application_protocol=name(0, result.application),
            category=name(1, result.category),
            confidence=name(2, result.confidence),
            master_id=result.master,
            application_id=result.application,
            category_id=result.category,
            confidence_id=result.confidence,
            state=("inspecting", "partial", "monitoring", "classified")[result.state],
        )

    def observe(self, flow_id: int, packet: bytes, timestamp: float) -> Classification:
        if self.error or not self._module:
            return self._empty("unavailable", "backend_unavailable")
        if flow_id not in self._states:
            if len(self._states) >= self.max_flows:
                self.capacity_skips += 1
                return self._empty("unclassified", "capacity_limit")
            pointer = self._lib.dcnmc_flow_new()
            if not pointer:
                self.failures += 1
                return self._empty("error", "allocation_failed")
            self._states[flow_id] = (pointer, 0)
        pointer, count = self._states[flow_id]
        self.packets += 1
        result = _Result()
        # Relative event time is monotonic at the tracker boundary.
        ms = max(0, min(int(timestamp * 1000), 2**64 - 1))
        code = self._lib.dcnmc_packet(
            self._module, pointer, packet, len(packet), ms, C.byref(result)
        )
        if code != 0:
            self.failures += 1
            self._release(flow_id)
            return self._empty("error", "unsupported_datagram")
        self._states[flow_id] = (pointer, count + 1)
        value = self._result(result)
        if result.state in (2, 3):
            self._release(flow_id)
            self._count(value)
            return replace(value, finalized=True, finalization_reason="engine_complete")
        if count + 1 >= self.max_packets:
            return self.finalize(flow_id, "packet_limit")
        return value

    def _release(self, flow_id: int) -> None:
        state = self._states.pop(flow_id, None)
        if state is not None:
            self._lib.dcnmc_flow_free(state[0])

    def _count(self, value: Classification) -> None:
        if value.master_id or value.application_id:
            self.classified += 1
        else:
            self.unclassified += 1

    def finalize(self, flow_id: int, reason: str) -> Classification:
        state = self._states.get(flow_id)
        if state is None:
            return self._empty("unclassified", reason)
        try:
            result = _Result()
            self._lib.dcnmc_finish(self._module, state[0], C.byref(result))
            value = replace(
                self._result(result), finalized=True, finalization_reason=reason
            )
            self._count(value)
            return value
        finally:
            self._release(flow_id)

    def status(self) -> dict:
        return {
            "enabled": True,
            "backend": "ndpi",
            "version": self.version,
            "healthy": self.error is None
            and self.failures == 0
            and self.capacity_skips == 0,
            "initialization_error": self.error,
            "packets_presented": self.packets,
            "failures": self.failures,
            "capacity_skips": self.capacity_skips,
            "native_states": len(self._states),
            "native_flow_bytes": self.flow_size,
            "completed_classified": self.classified,
            "completed_unclassified": self.unclassified,
        }

    def close(self) -> None:
        for flow_id in list(self._states):
            self._release(flow_id)
        if self._module:
            self._lib.dcnmc_close(self._module)
            self._module = None
