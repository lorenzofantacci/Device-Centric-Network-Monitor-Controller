"""Regenerate the deterministic two-device PCAP fixture.

Run from the repository root with the project environment. The generated file
contains documentation-only TEST-NET addresses and does not access the network.
"""

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap


GATEWAY_MAC = "02:00:00:00:00:01"
CLIENT_A_MAC = "02:00:00:00:00:11"
CLIENT_B_MAC = "02:00:00:00:00:12"
BASE = 1_700_000_000.0


def frame(src_mac: str, dst_mac: str, payload, offset: float):  # type: ignore[no-untyped-def]
    packet = Ether(src=src_mac, dst=dst_mac) / payload
    packet.time = BASE + offset
    return packet


packets = [
    frame(
        CLIENT_A_MAC,
        GATEWAY_MAC,
        IP(src="10.0.10.11", dst="1.1.1.1")
        / UDP(sport=53000, dport=53)
        / DNS(id=7, qd=DNSQR(qname="example.test")),
        0.0,
    ),
    frame(
        GATEWAY_MAC,
        CLIENT_A_MAC,
        IP(src="1.1.1.1", dst="10.0.10.11")
        / UDP(sport=53, dport=53000)
        / DNS(
            id=7,
            qr=1,
            qd=DNSQR(qname="example.test"),
            an=DNSRR(rrname="example.test", type="A", rdata="198.51.100.10"),
        ),
        0.1,
    ),
    frame(
        CLIENT_A_MAC,
        GATEWAY_MAC,
        IP(src="10.0.10.11", dst="198.51.100.10")
        / TCP(sport=50000, dport=443, flags="S", seq=100),
        0.2,
    ),
    frame(
        GATEWAY_MAC,
        CLIENT_A_MAC,
        IP(src="198.51.100.10", dst="10.0.10.11")
        / TCP(sport=443, dport=50000, flags="SA", seq=200, ack=101),
        0.3,
    ),
    frame(
        CLIENT_A_MAC,
        GATEWAY_MAC,
        IP(src="10.0.10.11", dst="198.51.100.10")
        / TCP(sport=50000, dport=443, flags="PA", seq=101, ack=201)
        / Raw(b"fixture request"),
        0.4,
    ),
    frame(
        GATEWAY_MAC,
        CLIENT_A_MAC,
        IP(src="198.51.100.10", dst="10.0.10.11")
        / TCP(sport=443, dport=50000, flags="PA", seq=201, ack=116)
        / Raw(b"fixture response"),
        0.5,
    ),
    frame(
        CLIENT_A_MAC,
        GATEWAY_MAC,
        IP(src="10.0.10.11", dst="198.51.100.10")
        / TCP(sport=50000, dport=443, flags="FA", seq=116, ack=217),
        0.6,
    ),
    frame(
        GATEWAY_MAC,
        CLIENT_A_MAC,
        IP(src="198.51.100.10", dst="10.0.10.11")
        / TCP(sport=443, dport=50000, flags="FA", seq=217, ack=117),
        0.7,
    ),
    frame(
        CLIENT_B_MAC,
        GATEWAY_MAC,
        IP(src="10.0.10.12", dst="203.0.113.20")
        / UDP(sport=51000, dport=12345)
        / Raw(b"udp request"),
        1.0,
    ),
    frame(
        GATEWAY_MAC,
        CLIENT_B_MAC,
        IP(src="203.0.113.20", dst="10.0.10.12")
        / UDP(sport=12345, dport=51000)
        / Raw(b"udp response"),
        1.1,
    ),
    frame(
        CLIENT_B_MAC,
        GATEWAY_MAC,
        IP(src="10.0.10.12", dst="198.51.100.10")
        / TCP(sport=50000, dport=443, flags="S", seq=300),
        1.2,
    ),
    frame(
        GATEWAY_MAC,
        CLIENT_B_MAC,
        IP(src="198.51.100.10", dst="10.0.10.12")
        / TCP(sport=443, dport=50000, flags="SA", seq=400, ack=301),
        1.3,
    ),
]


target = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "reference.pcap"
target.parent.mkdir(parents=True, exist_ok=True)
wrpcap(str(target), packets)
print(f"wrote {len(packets)} packets to {target}")

