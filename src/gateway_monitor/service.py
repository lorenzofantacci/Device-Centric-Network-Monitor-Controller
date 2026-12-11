"""Background capture and expiry service shared by the CLI and web UI."""

from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import Event, RLock, Thread
from typing import Any

from scapy.packet import NoPayload, Packet

from .capture import (
    CaptureLossInterval,
    CaptureResult,
    CaptureSocketStats,
    LivePacketSource,
    PacketSource,
)
from .packet import LiveFrame, decode_live_frame, normalize_packet, outer_ipv4_layer
from .tracker import TrafficTracker

LOG = logging.getLogger("dcnmc.service")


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
    mean_processing_us: float = 0.0
    peak_processing_us: float = 0.0
    kernel_capture_drops: int | None = None
    capture_socket: CaptureSocketStats | None = None
    last_capture_loss: CaptureLossInterval | None = None
    ipv6_packets_normalized: int = 0
    capture_state: str | None = None
    capture_error: str | None = None
    capture_socket_generations: int = 0
    expiry_error: str | None = None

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
        self._ipv6_packets_normalized = 0
        self._normalization_errors = 0
        self._fatal_error: str | None = None
        self._expiry_error: str | None = None
        self._dhcp_last_read_at: float | None = None
        self._dhcp_active_leases = 0
        self._dhcp_malformed_lines = 0
        self._dhcp_error: str | None = None
        self._processing_ns = 0
        self._peak_processing_ns = 0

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
        socket_stats = (
            self.source.socket_stats
            if isinstance(self.source, LivePacketSource)
            else None
        )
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
                mean_processing_us=(
                    self._processing_ns / max(self._packets_normalized, 1) / 1000
                ),
                peak_processing_us=self._peak_processing_ns / 1000,
                kernel_capture_drops=(
                    socket_stats.dropped_packets if socket_stats is not None else None
                ),
                capture_socket=socket_stats,
                last_capture_loss=self.source.last_capture_loss
                if isinstance(self.source, LivePacketSource)
                else None,
                ipv6_packets_normalized=self._ipv6_packets_normalized,
                capture_state=self.source.state
                if isinstance(self.source, LivePacketSource)
                else None,
                capture_error=self.source.capture_error
                if isinstance(self.source, LivePacketSource)
                else None,
                capture_socket_generations=self.source.socket_generations
                if isinstance(self.source, LivePacketSource)
                else 0,
                expiry_error=self._expiry_error,
            )

    def _capture_worker(self) -> None:
        def process(raw_packet: Any) -> None:
            started = time.perf_counter_ns()
            with self._lock:
                self._packets_seen += 1
            try:
                ipv6 = self.tracker.config.ipv6_network is not None
                if isinstance(raw_packet, LiveFrame):
                    normalized, l3 = decode_live_frame(
                        raw_packet.data, raw_packet.timestamp, include_ipv6=ipv6
                    )
                else:
                    normalized = normalize_packet(raw_packet, include_ipv6=ipv6)
                    l3 = b""
            # Packet bytes are untrusted and Scapy can raise several unrelated
            # decoder exceptions. One malformed packet must not end observation.
            except Exception:  # noqa: BLE001
                with self._lock:
                    self._normalization_errors += 1
                return
            if normalized is not None:
                # Packet bytes stay local to this callback and native processing.
                def classification_bytes() -> bytes:
                    if isinstance(raw_packet, LiveFrame):
                        return bytes(l3)
                    try:
                        ip = outer_ipv4_layer(raw_packet)
                        if ip is not None:
                            return (ip.original or bytes(ip))[: normalized.ip_bytes]
                    except Exception:  # noqa: BLE001
                        # The classifier reports missing input; accounting still runs.
                        pass
                    return b""

                self.tracker.process(
                    normalized,
                    event_time_mode=self.event_time_expiry,
                    l3_bytes=classification_bytes
                    if self.tracker.classification_enabled
                    else b"",
                )
                with self._lock:
                    self._packets_normalized += 1
                    if normalized.ip_version == 6:
                        self._ipv6_packets_normalized += 1
                    if not self.event_time_expiry:
                        elapsed = time.perf_counter_ns() - started
                        self._processing_ns += elapsed
                        self._peak_processing_ns = max(
                            self._peak_processing_ns, elapsed
                        )

        def handle(raw_packet: Any) -> None:
            try:
                process(raw_packet)
            finally:
                if isinstance(self.source, LivePacketSource):
                    # Scapy links each payload back to its parent. Cut those
                    # cycles before large offloaded frames accumulate in GC.
                    while isinstance(raw_packet, Packet) and not isinstance(
                        raw_packet.payload, NoPayload
                    ):
                        payload = raw_packet.payload
                        raw_packet.remove_payload()
                        raw_packet = payload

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
        next_flush = time.monotonic()
        while not self._stop.wait(self.expiry_poll_seconds):
            try:
                self.tracker.expire()
                # Expire stale identity claims (DHCP leases and, when
                # configured, packet-sourced current addresses) under the same
                # error handling, so an address change reaches policy
                # reconciliation instead of drifting until the next event.
                self.tracker.refresh_identities()
                if self.tracker.history is not None:
                    self.tracker.history.flush(time.time())
                if (
                    self.tracker.analytics is not None
                    and time.monotonic() >= next_flush
                ):
                    self.tracker.analytics.flush(time.time())
                    next_flush = time.monotonic() + 5
            # A transient storage or flow error must not silently stop expiry,
            # history flushing, and analytics flushing for the process lifetime.
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    self._expiry_error = f"{type(exc).__name__}: {exc}"
                LOG.warning("expiry worker iteration failed", exc_info=True)
            else:
                with self._lock:
                    self._expiry_error = None

    def _dhcp_worker(self) -> None:
        assert self.dhcp_lease_file is not None
        while not self._stop.is_set():
            try:
                text = self.dhcp_lease_file.read_text(encoding="utf-8")
                result = self.tracker.ingest_dnsmasq_text(text, wait_for_db=False)
            except (OSError, UnicodeError, sqlite3.Error) as exc:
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
