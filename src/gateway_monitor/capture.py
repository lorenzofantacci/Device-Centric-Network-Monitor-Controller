"""Packet sources for deterministic PCAP replay and Linux live capture."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from typing import Any, Protocol

from scapy.sendrecv import sniff
from scapy.utils import PcapReader

from .packet import is_supported_outer_ipv4

PacketHandler = Callable[[Any], None]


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


@dataclass(frozen=True, slots=True)
class LivePacketSource:
    interface: str
    poll_seconds: float = 1.0

    def run(self, handler: PacketHandler, stop_event: Event) -> CaptureResult:
        """Capture IPv4 packets in bounded polls so shutdown never needs traffic.

        This path requires Linux packet-capture privileges in the supported
        deployment. It intentionally avoids a kernel BPF expression so libpcap
        compilation is not an additional runtime requirement for Scapy.
        """

        packets_seen = 0

        def receive(packet: Any) -> None:
            nonlocal packets_seen
            if is_supported_outer_ipv4(packet):
                handler(packet)
                packets_seen += 1

        while not stop_event.is_set():
            sniff(
                iface=self.interface,
                store=False,
                timeout=self.poll_seconds,
                prn=receive,
                lfilter=is_supported_outer_ipv4,
            )
        return CaptureResult(packets_seen=packets_seen, stopped=True)
