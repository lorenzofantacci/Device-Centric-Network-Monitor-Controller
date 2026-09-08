"""Background capture and expiry service shared by the CLI and web UI."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import Event, RLock, Thread
from typing import Any

from .capture import CaptureResult, PacketSource
from .packet import normalize_packet, outer_ipv4_layer
from .tracker import TrafficTracker


@dataclass(frozen=True, slots=True)
class ServiceStatus:
    running: bool
    capture_completed: bool
    packets_seen: int
    packets_normalized: int
    normalization_errors: int
    fatal_error: str | None
    dhcp_enabled: bool
    dhcp_last_read_at: float | None
    dhcp_active_leases: int
    dhcp_malformed_lines: int
    dhcp_error: str | None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class MonitorService:
    def __init__(
        self,
        source: PacketSource,
        tracker: TrafficTracker,
        *,
        expiry_poll_seconds: float = 1.0,
        run_expiry: bool = True,
        event_time_expiry: bool = False,
        dhcp_lease_file: Path | None = None,
        dhcp_poll_seconds: float = 5.0,
    ) -> None:
        if run_expiry and event_time_expiry:
            raise ValueError("wall-clock and event-time expiry cannot both be enabled")
        self.source = source
        self.tracker = tracker
        self.expiry_poll_seconds = expiry_poll_seconds
        self.run_expiry = run_expiry
        self.event_time_expiry = event_time_expiry
        self.dhcp_lease_file = dhcp_lease_file
        self.dhcp_poll_seconds = dhcp_poll_seconds
        self._stop = Event()
        self._lock = RLock()
        self._capture_thread: Thread | None = None
        self._expiry_thread: Thread | None = None
        self._dhcp_thread: Thread | None = None
        self._running = False
        self._capture_completed = False
        self._packets_seen = 0
        self._packets_normalized = 0
        self._normalization_errors = 0
        self._fatal_error: str | None = None
        self._dhcp_last_read_at: float | None = None
        self._dhcp_active_leases = 0
        self._dhcp_malformed_lines = 0
        self._dhcp_error: str | None = None

    def start(self) -> None:
        with self._lock:
            if self._capture_thread is not None:
                raise RuntimeError("monitor service can only be started once")
            self._running = True
            self._capture_thread = Thread(
                target=self._capture_worker, name="dcnmc-capture", daemon=True
            )
            self._capture_thread.start()
            if self.run_expiry:
                self._expiry_thread = Thread(
                    target=self._expiry_worker, name="dcnmc-expiry", daemon=True
                )
                self._expiry_thread.start()
            if self.dhcp_lease_file is not None:
                self._dhcp_thread = Thread(
                    target=self._dhcp_worker, name="dcnmc-dhcp", daemon=True
                )
                self._dhcp_thread.start()

    def stop(self, join_timeout: float = 3.0) -> None:
        self._stop.set()
        capture = self._capture_thread
        expiry = self._expiry_thread
        dhcp = self._dhcp_thread
        if capture is not None:
            capture.join(join_timeout)
        if expiry is not None:
            expiry.join(join_timeout)
        if dhcp is not None:
            dhcp.join(join_timeout)
        with self._lock:
            self._running = bool(capture and capture.is_alive())
        if any(worker and worker.is_alive() for worker in (capture, expiry, dhcp)):
            raise RuntimeError("monitor worker did not stop; resources remain owned")

    def wait(self, timeout: float | None = None) -> bool:
        capture = self._capture_thread
        if capture is None:
            raise RuntimeError("monitor service has not been started")
        capture.join(timeout)
        return not capture.is_alive()

    def status(self) -> ServiceStatus:
        with self._lock:
            return ServiceStatus(
                running=self._running,
                capture_completed=self._capture_completed,
                packets_seen=self._packets_seen,
                packets_normalized=self._packets_normalized,
                normalization_errors=self._normalization_errors,
                fatal_error=self._fatal_error,
                dhcp_enabled=self.dhcp_lease_file is not None,
                dhcp_last_read_at=self._dhcp_last_read_at,
                dhcp_active_leases=self._dhcp_active_leases,
                dhcp_malformed_lines=self._dhcp_malformed_lines,
                dhcp_error=self._dhcp_error,
            )

    def _capture_worker(self) -> None:
        def handle(raw_packet: Any) -> None:
            with self._lock:
                self._packets_seen += 1
            try:
                normalized = normalize_packet(raw_packet)
            # Packet bytes are untrusted and Scapy can raise several unrelated
            # decoder exceptions. One malformed packet must not end observation.
            except Exception:  # noqa: BLE001
                with self._lock:
                    self._normalization_errors += 1
                return
            if normalized is not None:
                # Packet bytes stay local to this callback and native processing.
                l3 = b""
                if self.tracker.classification_enabled:
                    try:
                        ip = outer_ipv4_layer(raw_packet)
                        l3 = bytes(ip)[: normalized.ip_bytes] if ip is not None else b""
                    except Exception:  # noqa: BLE001
                        # The classifier reports missing input; accounting still runs.
                        pass
                self.tracker.process(
                    normalized, event_time_mode=self.event_time_expiry, l3_bytes=l3
                )
                with self._lock:
                    self._packets_normalized += 1

        try:
            result: CaptureResult = self.source.run(handle, self._stop)
            if self.event_time_expiry:
                self.tracker.finish_classification()
            # The packet source count includes all source-delivered packets and
            # should agree with the callback count. Preserve the larger value if
            # a source reports a packet immediately around shutdown.
            with self._lock:
                self._packets_seen = max(self._packets_seen, result.packets_seen)
                self._capture_completed = not result.stopped
        # PacketSource includes an external capture library; surface any fatal
        # source failure through health/status instead of losing the thread.
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._fatal_error = f"{type(exc).__name__}: {exc}"
        finally:
            with self._lock:
                self._running = False

    def _expiry_worker(self) -> None:
        while not self._stop.wait(self.expiry_poll_seconds):
            self.tracker.expire()

    def _dhcp_worker(self) -> None:
        assert self.dhcp_lease_file is not None
        while not self._stop.is_set():
            try:
                text = self.dhcp_lease_file.read_text(encoding="utf-8")
                result = self.tracker.ingest_dnsmasq_text(text)
            except (OSError, UnicodeError) as exc:
                with self._lock:
                    self._dhcp_error = f"{type(exc).__name__}: {exc}"
            else:
                with self._lock:
                    self._dhcp_last_read_at = time.time()
                    self._dhcp_active_leases = result.active
                    self._dhcp_malformed_lines = result.malformed
                    self._dhcp_error = None
            if self._stop.wait(self.dhcp_poll_seconds):
                return
