"""Packet sources for deterministic PCAP replay and Linux live capture."""

from __future__ import annotations

import ctypes
import errno
import logging
import select
import socket
import struct
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event
from typing import Any, Protocol

from scapy.config import conf
from scapy.sendrecv import sniff
from scapy.utils import PcapReader

from .packet import LiveFrame, is_supported_outer_ipv4, outer_ip_layer

PacketHandler = Callable[[Any], None]
LOG = logging.getLogger("dcnmc.capture")
_SOL_PACKET = 263
_PACKET_STATISTICS = 6
_SO_ATTACH_FILTER = 26
_SO_RCVBUFFORCE = 33
_RECEIVE_BUFFER_BYTES = 4 * 1024 * 1024
CAPTURE_LOSS_HISTORY_LIMIT = 64
_RETRYABLE = {errno.ENODEV, errno.ENETDOWN, errno.ENXIO, errno.ENOBUFS, errno.EIO}


def _attach_ethernet_filter(capture_socket: socket.socket, include_ipv6: bool) -> None:
    # Linux classic BPF: load the Ethernet type, then allow IP and VLAN frames.
    # Tagged traffic is checked for its inner network protocol in userspace.
    accepted = (0x0800, 0x8100, 0x88A8)
    if include_ipv6:
        accepted += (0x86DD,)
    instructions = [(0x28, 0, 0, 12)]
    instructions.extend(
        (0x15, len(accepted) - index, 0, ether_type)
        for index, ether_type in enumerate(accepted)
    )
    instructions.extend(((0x06, 0, 0, 0), (0x06, 0, 0, 0xFFFFFFFF)))
    code = b"".join(struct.pack("@HBBI", *instruction) for instruction in instructions)
    program = ctypes.create_string_buffer(code)
    descriptor = struct.pack("@HP", len(instructions), ctypes.addressof(program))
    capture_socket.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, descriptor)


@dataclass(frozen=True, slots=True)
class CaptureSocketStats:
    opened_at: float
    sampled_at: float
    offered_packets: int
    dropped_packets: int
    receive_buffer_bytes: int


@dataclass(frozen=True, slots=True)
class CaptureLossInterval:
    start: float
    end: float
    offered_packets: int
    dropped_packets: int


@dataclass(frozen=True, slots=True)
class CaptureResult:
    packets_seen: int
    stopped: bool


class PacketSource(Protocol):
    def run(self, handler: PacketHandler, stop_event: Event) -> CaptureResult:
        """Deliver packets until exhausted or stopped."""


@dataclass(frozen=True, slots=True)
class PcapFileSource:
    path: Path
    replay_speed: float = 0.0

    def run(self, handler: PacketHandler, stop_event: Event) -> CaptureResult:
        if self.replay_speed < 0:
            raise ValueError("replay_speed cannot be negative")

        packets_seen = 0
        previous_timestamp: float | None = None
        with PcapReader(str(self.path)) as reader:
            for packet in reader:
                if stop_event.is_set():
                    return CaptureResult(packets_seen=packets_seen, stopped=True)
                timestamp = float(packet.time)
                if self.replay_speed and previous_timestamp is not None:
                    delay = max(
                        0.0, (timestamp - previous_timestamp) / self.replay_speed
                    )
                    if stop_event.wait(delay):
                        return CaptureResult(packets_seen=packets_seen, stopped=True)
                handler(packet)
                packets_seen += 1
                previous_timestamp = timestamp
        return CaptureResult(packets_seen=packets_seen, stopped=False)


@dataclass(slots=True)
class LivePacketSource:
    interface: str
    poll_seconds: float = 1.0
    include_ipv6: bool = False
    socket_stats: CaptureSocketStats | None = field(default=None, init=False)
    last_capture_loss: CaptureLossInterval | None = field(default=None, init=False)
    recent_capture_losses: tuple[CaptureLossInterval, ...] = field(
        default=(), init=False
    )
    capture_error: str | None = field(default=None, init=False)
    capture_ready: bool = field(default=False, init=False)
    socket_generations: int = field(default=0, init=False)
    _last_drop_at: float | None = field(default=None, init=False)

    @property
    def state(self) -> str:
        if not self.capture_ready:
            return "unavailable"
        if self.socket_stats is None or (
            self._last_drop_at is not None
            and time.monotonic() - self._last_drop_at < 30
        ):
            return "degraded"
        return "healthy"

    @property
    def kernel_capture_drops(self) -> int | None:
        stats = self.socket_stats
        return stats.dropped_packets if stats is not None else None

    def run(self, handler: PacketHandler, stop_event: Event) -> CaptureResult:
        """Capture IPv4 packets in bounded polls so shutdown never needs traffic.

        This path requires Linux packet-capture privileges in the supported
        deployment. The fixed Ethernet filter avoids a libpcap dependency.
        """

        packets_seen = 0

        def receive(packet: Any) -> None:
            nonlocal packets_seen, handler_error
            try:
                handler(packet)
            except Exception as exc:
                # A failed consumer is fatal even when Scapy closes the socket
                # and swallows its exception.
                handler_error = exc
                raise
            packets_seen += 1

        handler_error: Exception | None = None
        backoff = 1
        while not stop_event.is_set():
            generation = self.socket_generations
            try:
                self._capture(receive, stop_event)
            except OSError as exc:
                if handler_error is not None:
                    raise RuntimeError(
                        "capture packet handler failed"
                    ) from handler_error
                if exc.errno not in _RETRYABLE:
                    raise
                if self.capture_error is None:
                    LOG.warning("capture unavailable on %s: %s", self.interface, exc)
                self.capture_ready = False
                self.capture_error = str(exc)
                if self.socket_generations != generation:
                    backoff = 1
                stop_event.wait(backoff)
                backoff = min(backoff * 2, 8)
            finally:
                self.capture_ready = False
        return CaptureResult(packets_seen=packets_seen, stopped=True)

    def _interface_index(self) -> int:
        try:
            return socket.if_nametoindex(self.interface)
        except OSError as exc:
            raise OSError(
                errno.ENODEV, f"interface {self.interface} is absent"
            ) from exc

    def _capture(self, receive: PacketHandler, stop_event: Event) -> None:
        self.socket_stats = None
        self._last_drop_at = None
        index = self._interface_index()
        if self.capture_error is not None:
            # Scapy can retain the old ifindex when USB returns with the same name.
            conf.ifaces.reload()
        offered = dropped = 0
        with closing(conf.L2listen(iface=self.interface, nofilter=1)) as listener:
            capture_socket = listener.ins
            _attach_ethernet_filter(capture_socket, self.include_ipv6)
            # Clear the initial unfiltered socket statistics before counting.
            try:
                capture_socket.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, 8)
                track_socket = True
            except OSError:
                track_socket = False
            opened_at = time.time()
            previous_sample = opened_at
            # Give bursts room to drain without changing the host's socket limits.
            try:
                capture_socket.setsockopt(
                    socket.SOL_SOCKET, _SO_RCVBUFFORCE, self._buffer_request
                )
            except OSError:
                capture_socket.setsockopt(
                    socket.SOL_SOCKET, socket.SO_RCVBUF, _RECEIVE_BUFFER_BYTES
                )
            buffer_bytes = capture_socket.getsockopt(
                socket.SOL_SOCKET, socket.SO_RCVBUF
            )
            self.socket_generations += 1
            self.capture_ready = True
            if self.capture_error is not None:
                LOG.info("capture recovered on %s", self.interface)
                self.capture_error = None
            while not stop_event.is_set():
                self._poll(listener, receive, stop_event)
                if listener.closed or self._interface_index() != index:
                    self.capture_ready = False
                    raise OSError(
                        errno.ENETDOWN, f"capture socket lost on {self.interface}"
                    )
                # Linux resets socket-local statistics after every read.
                if not track_socket:
                    continue
                try:
                    stats = capture_socket.getsockopt(
                        _SOL_PACKET, _PACKET_STATISTICS, 8
                    )
                except OSError:
                    self.socket_stats = None
                else:
                    poll_offered, poll_drops = struct.unpack("=II", stats)
                    offered += poll_offered
                    dropped += poll_drops
                    sampled_at = time.time()
                    if poll_drops:
                        self._last_drop_at = time.monotonic()
                        self.last_capture_loss = CaptureLossInterval(
                            previous_sample, sampled_at, poll_offered, poll_drops
                        )
                        self.recent_capture_losses = (
                            *self.recent_capture_losses[
                                -(CAPTURE_LOSS_HISTORY_LIMIT - 1) :
                            ],
                            self.last_capture_loss,
                        )
                    self.socket_stats = CaptureSocketStats(
                        opened_at, sampled_at, offered, dropped, buffer_bytes
                    )
                    previous_sample = sampled_at

    _buffer_request = _RECEIVE_BUFFER_BYTES

    def _poll(self, listener: Any, receive: PacketHandler, stop_event: Event) -> None:
        def supported(packet: Any) -> bool:
            if self.include_ipv6:
                return outer_ip_layer(packet) is not None
            return is_supported_outer_ipv4(packet)

        sniff(
            opened_socket=listener,
            store=False,
            timeout=self.poll_seconds,
            prn=receive,
            lfilter=supported,
        )


class LinuxPacketSource(LivePacketSource):
    """Read bounded batches of raw Ethernet frames and keep the kernel timestamps."""

    __slots__ = ()
    _buffer_request = 16 * 1024 * 1024

    def _poll(self, listener: Any, receive: PacketHandler, stop_event: Event) -> None:
        capture_socket = listener.ins
        capture_socket.setblocking(False)
        until = time.monotonic() + self.poll_seconds
        while not stop_event.is_set() and (remaining := until - time.monotonic()) > 0:
            if not select.select([capture_socket], [], [], remaining)[0]:
                return
            for _ in range(128):
                try:
                    _, raw, timestamp = listener.recv_raw()
                except BlockingIOError:
                    break
                if raw is not None:
                    receive(
                        LiveFrame(
                            raw,
                            float(timestamp) if timestamp is not None else time.time(),
                        )
                    )
