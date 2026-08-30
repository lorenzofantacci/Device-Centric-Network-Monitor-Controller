import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import GRE, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from gateway_monitor.capture import PcapFileSource
from gateway_monitor.packet import normalize_packet


class PacketNormalizationTests(unittest.TestCase):
    def test_normalizes_tcp_and_uses_ip_length(self) -> None:
        packet = (
            Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / TCP(sport=50000, dport=443, flags="S", seq=1234, ack=5678)
            / Raw(b"hello")
        )
        packet.time = 1000.25
        normalized = normalize_packet(Ether(bytes(packet)))
        assert normalized is not None
        self.assertEqual(normalized.protocol, "TCP")
        self.assertEqual(normalized.src_port, 50000)
        self.assertEqual(normalized.dst_port, 443)
        self.assertEqual(normalized.ip_bytes, 45)
        self.assertEqual(normalized.tcp_flags, 0x02)
        self.assertEqual(normalized.tcp_sequence, 1234)
        self.assertEqual(normalized.tcp_acknowledgment, 5678)
        self.assertEqual(normalized.src_mac, "02:00:00:00:00:11")

    def test_extracts_plaintext_ipv4_dns_answers(self) -> None:
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:11")
            / IP(src="10.0.10.1", dst="10.0.10.11")
            / UDP(sport=53, dport=53000)
            / DNS(
                id=1,
                qr=1,
                qd=DNSQR(qname="example.test"),
                an=DNSRR(rrname="example.test", type="A", rdata="198.51.100.10"),
            )
        )
        normalized = normalize_packet(Ether(bytes(packet)))
        assert normalized is not None
        self.assertEqual(len(normalized.dns_answers), 1)
        self.assertEqual(normalized.dns_answers[0].name, "example.test")
        self.assertEqual(normalized.dns_answers[0].address, "198.51.100.10")

    def test_ignores_non_ipv4(self) -> None:
        self.assertIsNone(normalize_packet(Ether() / Raw(b"not ip")))

    def test_does_not_treat_ip_in_ip_transport_as_outer_transport(self) -> None:
        packet = (
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.1")
            / IP(src="192.0.2.1", dst="203.0.113.1")
            / TCP(sport=1234, dport=443)
        )
        normalized = normalize_packet(Ether(bytes(packet)))
        assert normalized is not None
        self.assertEqual(normalized.protocol, "OTHER")
        self.assertIsNone(normalized.src_port)
        self.assertIsNone(normalized.dst_port)

    def test_does_not_treat_gre_transport_or_dns_as_outer_metadata(self) -> None:
        packet = (
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.1")
            / GRE()
            / IP(src="192.0.2.1", dst="203.0.113.1")
            / UDP(sport=53, dport=53000)
            / DNS(
                qr=1,
                qd=DNSQR(qname="inner.test"),
                an=DNSRR(rrname="inner.test", type="A", rdata="203.0.113.9"),
            )
        )
        normalized = normalize_packet(Ether(bytes(packet)))
        assert normalized is not None
        self.assertEqual(normalized.protocol, "OTHER")
        self.assertEqual(normalized.dns_answers, ())


class PcapReplayTests(unittest.TestCase):
    def test_replays_packets_in_file_order(self) -> None:
        packets = [
            Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=1, dport=2),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:11")
            / IP(src="198.51.100.10", dst="10.0.10.11")
            / UDP(sport=2, dport=1),
        ]
        packets[0].time = 100.0
        packets[1].time = 101.0
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pcap"
            wrpcap(str(path), packets)
            seen = []
            result = PcapFileSource(path).run(seen.append, Event())
        self.assertEqual(result.packets_seen, 2)
        self.assertFalse(result.stopped)
        self.assertEqual(
            [packet[IP].src for packet in seen], ["10.0.10.11", "198.51.100.10"]
        )


if __name__ == "__main__":
    unittest.main()
