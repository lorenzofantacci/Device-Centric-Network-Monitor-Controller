#!/usr/bin/env python3
"""Controlled reserved-address DNS and HTTP exchange; no private capture data."""

from __future__ import annotations

import sys
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap


def packets():
    client, gateway, remote = "10.0.10.11", "10.0.10.1", "198.51.100.10"
    outbound = Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
    inbound = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:11")
    request = b"GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: fixture\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    rows = [
        outbound
        / IP(src=client, dst=gateway)
        / UDP(sport=53000, dport=53)
        / DNS(id=1, qd=DNSQR(qname="example.test")),
        inbound
        / IP(src=gateway, dst=client)
        / UDP(sport=53, dport=53000)
        / DNS(
            id=1,
            qr=1,
            qd=DNSQR(qname="example.test"),
            an=DNSRR(rrname="example.test", rdata=remote),
        ),
        outbound
        / IP(src=client, dst=remote)
        / TCP(sport=50000, dport=80, flags="S", seq=1),
        inbound
        / IP(src=remote, dst=client)
        / TCP(sport=80, dport=50000, flags="SA", seq=1, ack=2),
        outbound
        / IP(src=client, dst=remote)
        / TCP(sport=50000, dport=80, flags="PA", seq=2, ack=2)
        / Raw(request),
        inbound
        / IP(src=remote, dst=client)
        / TCP(sport=80, dport=50000, flags="PA", seq=2, ack=2 + len(request))
        / Raw(response),
        outbound
        / IP(src=client, dst=remote)
        / TCP(
            sport=50000,
            dport=80,
            flags="R",
            seq=2 + len(request),
            ack=2 + len(response),
        ),
        outbound
        / IP(src=client, dst="198.51.100.20")
        / UDP(sport=50001, dport=59999)
        / Raw(b"unclassified-fixture"),
    ]
    for index, row in enumerate(rows):
        row.time = 1700000000 + index * 0.1
    return rows


if __name__ == "__main__":
    wrpcap(str(Path(sys.argv[1])), packets())
