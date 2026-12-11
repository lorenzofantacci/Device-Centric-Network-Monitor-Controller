"""Packet normalization shared by live capture and PCAP replay."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Any

from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
)
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether
from scapy.packet import NoPayload, Packet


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
    ip_version: int = 4
    ipv6_neighbor_source: bool = False


@dataclass(frozen=True, slots=True)
class LiveFrame:
    data: bytes
    timestamp: float


def decode_live_frame(
    data: bytes, timestamp: float, *, include_ipv6: bool
) -> tuple[NormalizedPacket | None, memoryview | bytes]:
    """Decode ordinary Ethernet TCP/UDP headers without dissecting their payload."""
    if len(data) < 14:
        return None, b""
    offset = 14
    kind = struct.unpack_from("!H", data, 12)[0]
    while kind in (0x8100, 0x88A8) and len(data) >= offset + 4:
        kind = struct.unpack_from("!H", data, offset + 2)[0]
        offset += 4
    if kind == 0x0800:
        if len(data) < offset + 20 or data[offset] != 0x45:
            return _decode_complex_frame(data, timestamp, include_ipv6)
        length = struct.unpack_from("!H", data, offset + 2)[0]
        fragment = struct.unpack_from("!H", data, offset + 6)[0] & 0x3FFF
        if fragment:
            return _decode_complex_frame(data, timestamp, include_ipv6)
        trans, protocol = offset + 20, data[offset + 9]
        ip_version = 4
    elif kind == 0x86DD and include_ipv6:
        if len(data) < offset + 40 or data[offset] >> 4 != 6:
            return _decode_complex_frame(data, timestamp, include_ipv6)
        length = 40 + struct.unpack_from("!H", data, offset + 4)[0]
        trans, protocol = offset + 40, data[offset + 6]
        ip_version = 6
    else:
        return None, b""

    header = {6: 20, 17: 8}.get(protocol)
    if header is None or min(offset + length, len(data)) < trans + header:
        return _decode_complex_frame(data, timestamp, include_ipv6)
    sport, dport = struct.unpack_from("!HH", data, trans)
    if sport in (53, 5353) or dport in (53, 5353):
        return _decode_complex_frame(data, timestamp, include_ipv6)
    tcp_flags, seq, ack = 0, None, None
    if protocol == 6:
        tcp_header = 4 * (data[trans + 12] >> 4)
        if tcp_header < 20 or trans + tcp_header > min(offset + length, len(data)):
            return _decode_complex_frame(data, timestamp, include_ipv6)
        seq, ack = struct.unpack_from("!II", data, trans + 4)
        tcp_flags = ((data[trans + 12] & 1) << 8) | data[trans + 13]
    if ip_version == 4:
        src = socket.inet_ntop(socket.AF_INET, data[offset + 12 : offset + 16])
        dst = socket.inet_ntop(socket.AF_INET, data[offset + 16 : trans])
    else:
        src = socket.inet_ntop(socket.AF_INET6, data[offset + 8 : offset + 24])
        dst = socket.inet_ntop(socket.AF_INET6, data[offset + 24 : trans])
    packet = NormalizedPacket(
        timestamp,
        src,
        dst,
        "TCP" if protocol == 6 else "UDP",
        sport,
        dport,
        length,
        data[6:12].hex(":"),
        data[:6].hex(":"),
        tcp_flags,
        seq,
        ack,
        ip_version=ip_version,
    )
    return packet, memoryview(data)[
        offset : offset + length
    ] if ip_version == 4 else b""


def _decode_complex_frame(
    data: bytes, timestamp: float, include_ipv6: bool
) -> tuple[NormalizedPacket | None, bytes]:
    frame = Ether(data)
    frame.time = timestamp
    try:
        packet = normalize_packet(frame, include_ipv6=include_ipv6)
        ip = outer_ipv4_layer(frame) if packet else None
        l3 = (
            (ip.original or bytes(ip))[: packet.ip_bytes]
            if ip is not None and packet
            else b""
        )
        return packet, l3
    finally:
        while isinstance(frame, Packet) and not isinstance(frame.payload, NoPayload):
            payload = frame.payload
            frame.remove_payload()
            frame = payload


def normalize_packet(
    packet: Any, *, include_ipv6: bool = False
) -> NormalizedPacket | None:
    """Return supported outer IP metadata.

    ``ip_bytes`` is the IPv4 total length (the Wireshark ``ip.len`` field), not
    Ethernet frame length. This makes accounting independent of link-layer
    padding and capture format.
    """

    ip_layer = outer_ip_layer(packet)
    if ip_layer is None or (isinstance(ip_layer, IPv6) and not include_ipv6):
        return None
    if isinstance(ip_layer, IPv6):
        transport = _ipv6_transport(ip_layer)
        # Jumbo payloads need separate validation of their hop-by-hop option.
        if ip_layer.plen is None:
            ip_layer = IPv6(bytes(ip_layer))
        if not ip_layer.plen and ip_layer.nh != 59:
            return None
        ip_length = 40 + int(ip_layer.plen)
        ip_version = 6
    else:
        transport = ip_layer.payload
        ip_length = (
            int(ip_layer.len) if ip_layer.len is not None else len(bytes(ip_layer))
        )
        ip_version = 4
    protocol = "OTHER"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags = 0
    tcp_sequence: int | None = None
    tcp_acknowledgment: int | None = None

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
        ip_version=ip_version,
        ipv6_neighbor_source=(
            isinstance(ip_layer, IPv6) and _neighbor_source(ip_layer, src_mac)
        ),
    )


def _neighbor_source(packet: IPv6, mac: str | None) -> bool:
    # Accept source evidence only, exclude DAD, proxies and fragmented ND.
    if packet.hlim != 255 or packet.src == "::" or mac is None:
        return False
    icmp = packet.payload
    if isinstance(icmp, ICMPv6ND_NS):
        option = icmp.getlayer(ICMPv6NDOptSrcLLAddr)
    elif isinstance(icmp, ICMPv6ND_NA) and icmp.tgt == packet.src:
        option = icmp.getlayer(ICMPv6NDOptDstLLAddr)
    else:
        return False
    return icmp.code == 0 and option is not None and str(option.lladdr).lower() == mac


def _ipv6_transport(packet: IPv6) -> Any:
    header = packet.payload
    for _ in range(8):
        if isinstance(header, IPv6ExtHdrFragment):
            if header.offset or header.m:
                return None
        elif not isinstance(
            header, (IPv6ExtHdrHopByHop, IPv6ExtHdrDestOpt, IPv6ExtHdrRouting)
        ):
            return header
        header = header.payload
    return None


def outer_ip_layer(packet: Any) -> IP | IPv6 | None:
    """Return only the captured frame's outer network layer."""

    if isinstance(packet, (IP, IPv6)):
        return packet
    if isinstance(packet, Ether):
        network_layer = packet.payload
        while isinstance(network_layer, (Dot1Q, Dot1AD)):
            network_layer = network_layer.payload
        if isinstance(network_layer, (IP, IPv6)):
            return network_layer
    return None


def outer_ipv4_layer(packet: Any) -> IP | None:
    layer = outer_ip_layer(packet)
    return layer if isinstance(layer, IP) else None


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
        if not isinstance(record, DNSRR) or int(record.type) not in (1, 28):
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
