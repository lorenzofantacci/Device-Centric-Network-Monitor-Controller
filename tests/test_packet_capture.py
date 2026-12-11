import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import GRE, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from gateway_monitor.capture import LivePacketSource, PcapFileSource
from gateway_monitor.packet import normalize_packet


class PacketNormalizationTests(unittest.TestCase):
    def test_live_header_path_matches_replay_and_avoids_dissecting_plain_ip(self):
        from gateway_monitor import packet as decoder

        src, dst = "02:00:00:00:00:11", "02:00:00:00:00:01"
        cases = (
            Ether(src=src, dst=dst)
            / IP(src="10.0.10.11", dst="198.51.100.2")
            / TCP(sport=50900, dport=443, flags="SAN", seq=5, ack=9)
            / Raw(b"tls"),
            Ether(src=src, dst=dst)
            / Dot1AD(vlan=8)
            / Dot1Q(vlan=9)
            / IPv6(src="fd01::1", dst="2001:db8::1")
            / UDP(sport=50900, dport=443)
            / Raw(b"quic"),
        )
        for pkt in cases:
            raw = bytes(pkt)
            replay = Ether(raw)
            replay.time = 1000.1
            expected = normalize_packet(replay, include_ipv6=True)
            with patch.object(
                decoder,
                "_decode_complex_frame",
                side_effect=AssertionError("slow path"),
                create=True,
            ):
                actual, l3 = decoder.decode_live_frame(raw, 1000.1, include_ipv6=True)
            self.assertEqual(actual, expected)
            self.assertEqual(bytes(l3), bytes(replay[IP]) if IP in replay else b"")

    def test_live_loss_interval_survives_socket_reopen(self):
        import struct

        source = LivePacketSource("lan0")
        with (
            patch("gateway_monitor.capture.conf.L2listen") as listen,
            patch("gateway_monitor.capture.socket.if_nametoindex", return_value=7),
            patch("gateway_monitor.capture.sniff") as sniff,
        ):
            listen.return_value.closed = False
            for offered, drops in ((12, 3), (18, 0)):
                stop = Event()
                sniff.side_effect = lambda **kwargs: stop.set()
                listen.return_value.ins.getsockopt.side_effect = [
                    bytes(8),
                    8192,
                    struct.pack("=II", offered, drops),
                ]
                source.run(list().append, stop)
        self.assertEqual(source.socket_stats.dropped_packets, 0)
        self.assertEqual(source.last_capture_loss.offered_packets, 12)
        self.assertEqual(source.last_capture_loss.dropped_packets, 3)
        self.assertLessEqual(
            source.last_capture_loss.start, source.last_capture_loss.end
        )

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

    def test_does_not_select_ipv4_nested_inside_outer_ipv6(self) -> None:
        for transport in (TCP(sport=1234, dport=443), UDP(sport=1234, dport=53)):
            with self.subTest(transport=transport.name):
                packet = (
                    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                    / IPv6(src="2001:db8::1", dst="2001:db8::2")
                    / IP(src="10.0.10.11", dst="198.51.100.1")
                    / transport
                )
                self.assertIsNone(normalize_packet(Ether(bytes(packet))))

    def test_normalizes_ipv4_through_ethernet_vlan_headers(self) -> None:
        cases = (
            (Dot1Q(vlan=10), TCP(sport=1234, dport=443), "TCP"),
            (Dot1Q(vlan=20), UDP(sport=1234, dport=53), "UDP"),
            (
                Dot1AD(vlan=100) / Dot1Q(vlan=200),
                UDP(sport=4321, dport=5353),
                "UDP",
            ),
        )
        for vlan_headers, transport, protocol in cases:
            with self.subTest(protocol=protocol, transport=transport.name):
                packet = (
                    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                    / vlan_headers
                    / IP(src="10.0.10.11", dst="198.51.100.1")
                    / transport
                )
                normalized = normalize_packet(Ether(bytes(packet)))
                assert normalized is not None
                self.assertEqual(normalized.protocol, protocol)
                self.assertEqual(normalized.src_port, int(transport.sport))
                self.assertEqual(normalized.dst_port, int(transport.dport))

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

    def test_live_capture_admission_uses_outer_ipv4_boundary(self) -> None:
        nested = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IPv6(src="2001:db8::1", dst="2001:db8::2")
            / IP(src="10.0.10.11", dst="198.51.100.1")
            / TCP(sport=1234, dport=443)
        )
        outer = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="10.0.10.11", dst="198.51.100.1")
            / UDP(sport=1234, dport=53)
        )
        vlan = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / Dot1Q(vlan=10)
            / IP(src="10.0.10.11", dst="198.51.100.1")
            / TCP(sport=4321, dport=443)
        )
        stop = Event()
        seen = []

        def fake_sniff(*, prn, lfilter, **_kwargs):  # type: ignore[no-untyped-def]
            for candidate in (nested, outer, vlan):
                if lfilter(candidate):
                    prn(candidate)
            stop.set()

        with (
            patch("gateway_monitor.capture.conf.L2listen") as listener_factory,
            patch("gateway_monitor.capture.socket.if_nametoindex", return_value=7),
            patch("gateway_monitor.capture.sniff", side_effect=fake_sniff),
        ):
            listener = listener_factory.return_value
            listener.closed = False
            listener.ins.getsockopt.return_value = bytes(8)
            result = LivePacketSource("lan0").run(seen.append, stop)
        listener.close.assert_called_once_with()
        self.assertEqual(result.packets_seen, 2)
        self.assertEqual(seen, [outer, vlan])

    def test_live_capture_keeps_one_socket_and_accumulates_drop_counters(self):
        import struct

        stop = Event()
        source = LivePacketSource("lan0")

        with (
            patch("gateway_monitor.capture.conf.L2listen") as listener_factory,
            patch("gateway_monitor.capture.socket.if_nametoindex", return_value=7),
            patch("gateway_monitor.capture.sniff") as sniff,
        ):
            listener = listener_factory.return_value
            listener.closed = False
            listener.ins.setsockopt.side_effect = [None, PermissionError(), None]
            listener.ins.getsockopt.side_effect = [
                bytes(8),
                425984,
                struct.pack("=II", 4, 1),
                struct.pack("=II", 9, 3),
            ]

            def poll(**_kwargs):
                if sniff.call_count == 2:
                    stop.set()

            sniff.side_effect = poll
            source.run([].append, stop)
        listener_factory.assert_called_once_with(iface="lan0", nofilter=1)
        self.assertEqual(
            [call.kwargs["opened_socket"] for call in sniff.call_args_list],
            [listener, listener],
        )
        self.assertEqual(listener.ins.setsockopt.call_count, 3)
        self.assertEqual(source.kernel_capture_drops, 4)
        self.assertEqual(source.socket_stats.offered_packets, 13)
        self.assertEqual(source.socket_stats.receive_buffer_bytes, 425984)
        self.assertLessEqual(
            source.socket_stats.opened_at, source.socket_stats.sampled_at
        )
        listener.close.assert_called_once_with()

    def test_live_capture_reopens_when_the_interface_index_changes(self):
        stop = Event()
        source = LivePacketSource("lan0")

        with (
            patch("gateway_monitor.capture.conf.L2listen") as open_listener,
            patch("gateway_monitor.capture.conf.ifaces.reload") as reload_interfaces,
            patch(
                "gateway_monitor.capture.socket.if_nametoindex",
                side_effect=[7, 8, 8, 8],
            ),
            patch("gateway_monitor.capture.sniff") as sniff,
            patch.object(stop, "wait", return_value=False) as backoff,
        ):
            listener = open_listener.return_value
            listener.closed = False
            listener.ins.getsockopt.side_effect = [
                bytes(8),
                425984,
                bytes(8),
                425984,
                bytes(8),
            ]

            def poll(**_kwargs):
                if sniff.call_count == 2:
                    stop.set()

            sniff.side_effect = poll
            self.assertTrue(source.run([].append, stop).stopped)

        backoff.assert_called_once_with(1)
        self.assertEqual(open_listener.call_count, 2)
        reload_interfaces.assert_called_once_with()
        self.assertEqual(source.socket_generations, 2)
        self.assertIsNone(source.capture_error)
        self.assertEqual(listener.close.call_count, 2)


if __name__ == "__main__":
    unittest.main()
