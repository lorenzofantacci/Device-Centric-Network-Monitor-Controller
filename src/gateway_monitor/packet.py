"""Packet normalization shared by live capture and PCAP replay."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether


@dataclass(frozen=True, slots=True)
class DnsAnswer:
    name: str
    address: str


@dataclass(frozen=True, slots=True)
class NormalizedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    ip_bytes: int
    src_mac: str | None
    dst_mac: str | None
    tcp_flags: int
    tcp_sequence: int | None = None
    tcp_acknowledgment: int | None = None
    dns_answers: tuple[DnsAnswer, ...] = ()


def normalize_packet(packet: Any) -> NormalizedPacket | None:
    """Return supported IPv4 metadata, or ``None`` for non-IPv4 packets.

    ``ip_bytes`` is the IPv4 total length (the Wireshark ``ip.len`` field), not
    Ethernet frame length. This makes accounting independent of link-layer
    padding and capture format.
    """

    ip_layer = outer_ipv4_layer(packet)
    if ip_layer is None:
        return None
    protocol = "OTHER"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags = 0
    tcp_sequence: int | None = None
    tcp_acknowledgment: int | None = None

    transport = ip_layer.payload
    if isinstance(transport, TCP):
        protocol = "TCP"
        src_port = int(transport.sport)
        dst_port = int(transport.dport)
        tcp_flags = int(transport.flags)
        tcp_sequence = int(transport.seq)
        tcp_acknowledgment = int(transport.ack)
    elif isinstance(transport, UDP):
        protocol = "UDP"
        src_port = int(transport.sport)
        dst_port = int(transport.dport)

    ip_length = int(ip_layer.len) if ip_layer.len is not None else len(bytes(ip_layer))
    src_mac = str(packet[Ether].src).lower() if Ether in packet else None
    dst_mac = str(packet[Ether].dst).lower() if Ether in packet else None

    return NormalizedPacket(
        timestamp=float(packet.time),
        src_ip=str(ip_layer.src),
        dst_ip=str(ip_layer.dst),
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        ip_bytes=ip_length,
        src_mac=src_mac,
        dst_mac=dst_mac,
        tcp_flags=tcp_flags,
        tcp_sequence=tcp_sequence,
        tcp_acknowledgment=tcp_acknowledgment,
        dns_answers=_dns_answers(transport),
    )


def outer_ipv4_layer(packet: Any) -> IP | None:
    """Return IPv4 only when it is the captured frame's outer network layer."""

    if isinstance(packet, IP):
        return packet
    if isinstance(packet, Ether):
        network_layer = packet.payload
        while isinstance(network_layer, (Dot1Q, Dot1AD)):
            network_layer = network_layer.payload
        if isinstance(network_layer, IP):
            return network_layer
    return None


def is_supported_outer_ipv4(packet: Any) -> bool:
    return outer_ipv4_layer(packet) is not None


def _dns_answers(transport: Any) -> tuple[DnsAnswer, ...]:
    dns = transport.payload if isinstance(transport, (TCP, UDP)) else None
    if not isinstance(dns, DNS):
        return ()
    if int(dns.qr) != 1 or int(dns.ancount or 0) <= 0:
        return ()

    answers: list[DnsAnswer] = []
    for index in range(int(dns.ancount)):
        try:
            record = dns.an[index]
        except (IndexError, TypeError):
            break
        if not isinstance(record, DNSRR) or int(record.type) != 1:
            continue
        name = _decode_dns_name(record.rrname)
        address = str(record.rdata)
        if name and address:
            answers.append(DnsAnswer(name=name, address=address))
    return tuple(answers)


def _decode_dns_name(value: bytes | str) -> str:
    if isinstance(value, bytes):
        # DNS labels on the wire are bytes. ASCII preserves ordinary names and
        # produces an honest replacement marker for malformed/non-ASCII input;
        # Python's IDNA codec does not support replacement error handling.
        decoded = value.decode("ascii", errors="replace")
    else:
        decoded = str(value)
    return decoded.rstrip(".").lower()
