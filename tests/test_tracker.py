import unittest
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network

from gateway_monitor.config import MonitorConfig
from gateway_monitor.packet import DnsAnswer, NormalizedPacket
from gateway_monitor.tracker import TrafficTracker, attribute_packet


def monitor_config(**overrides: object) -> MonitorConfig:
    values = {
        "lan_interface": "lan0",
        "internal_network": IPv4Network("10.0.10.0/24"),
        "gateway_ips": frozenset({IPv4Address("10.0.10.1")}),
        "tcp_idle_timeout_seconds": 100.0,
        "tcp_closing_timeout_seconds": 10.0,
        "udp_idle_timeout_seconds": 30.0,
        "rate_window_seconds": 5.0,
        "dns_context_seconds": 60.0,
        "recent_flow_limit": 10,
        "destination_limit": 10,
    }
    values.update(overrides)
    return MonitorConfig(**values)  # type: ignore[arg-type]


def packet(
    timestamp: float,
    src: str,
    dst: str,
    *,
    protocol: str = "TCP",
    sport: int | None = 50000,
    dport: int | None = 443,
    ip_bytes: int = 40,
    flags: int = 0,
    seq: int = 1000,
    ack: int = 0,
    src_mac: str | None = "02:00:00:00:00:11",
    dst_mac: str | None = "02:00:00:00:00:01",
    dns: tuple[DnsAnswer, ...] = (),
) -> NormalizedPacket:
    src_is_client = src.startswith("10.0.10.") and src != "10.0.10.1"
    dst_is_client = dst.startswith("10.0.10.") and dst != "10.0.10.1"
    if (
        dst_is_client
        and not src_is_client
        and src_mac == "02:00:00:00:00:11"
        and dst_mac == "02:00:00:00:00:01"
    ):
        src_mac, dst_mac = dst_mac, src_mac
    return NormalizedPacket(
        timestamp=timestamp,
        src_ip=src,
        dst_ip=dst,
        protocol=protocol,
        src_port=sport,
        dst_port=dport,
        ip_bytes=ip_bytes,
        src_mac=src_mac,
        dst_mac=dst_mac,
        tcp_flags=flags,
        tcp_sequence=seq if protocol == "TCP" else None,
        tcp_acknowledgment=ack if protocol == "TCP" else None,
        dns_answers=dns,
    )


class AttributionTests(unittest.TestCase):
    def test_orients_both_directions_around_device(self) -> None:
        config = monitor_config()
        outbound = attribute_packet(packet(1, "10.0.10.11", "198.51.100.10"), config)
        inbound = attribute_packet(
            packet(
                2,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                src_mac="02:00:00:00:00:01",
                dst_mac="02:00:00:00:00:11",
            ),
            config,
        )
        assert outbound is not None and inbound is not None
        self.assertEqual(outbound.direction, "upload")
        self.assertEqual(inbound.direction, "download")
        self.assertEqual(outbound.device_port, inbound.device_port)
        self.assertEqual(outbound.remote_port, inbound.remote_port)
        self.assertEqual(inbound.device_mac, "02:00:00:00:00:11")

    def test_ignores_ambiguous_client_to_client_and_external(self) -> None:
        config = monitor_config()
        self.assertIsNone(
            attribute_packet(packet(1, "10.0.10.11", "10.0.10.12"), config)
        )
        self.assertIsNone(
            attribute_packet(packet(1, "198.51.100.1", "198.51.100.2"), config)
        )

    def test_attributes_client_to_gateway(self) -> None:
        result = attribute_packet(
            packet(1, "10.0.10.11", "10.0.10.1"), monitor_config()
        )
        assert result is not None
        self.assertEqual(result.device_ip, "10.0.10.11")

    def test_does_not_treat_network_or_broadcast_as_a_device(self) -> None:
        config = monitor_config()
        self.assertIsNone(
            attribute_packet(packet(1, "198.51.100.10", "10.0.10.0"), config)
        )
        self.assertIsNone(
            attribute_packet(packet(1, "198.51.100.10", "10.0.10.255"), config)
        )


class TrackerTests(unittest.TestCase):
    def test_combines_bidirectional_udp_and_counts_directions(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(
            packet(100, "10.0.10.11", "198.51.100.10", protocol="UDP", ip_bytes=60)
        )
        tracker.process(
            packet(
                101,
                "198.51.100.10",
                "10.0.10.11",
                protocol="UDP",
                sport=443,
                dport=50000,
                ip_bytes=100,
            )
        )
        device = tracker.device_snapshot("10.0.10.11", now=102)
        assert device is not None
        self.assertEqual(device.upload_bytes, 60)
        self.assertEqual(device.download_bytes, 100)
        self.assertEqual(device.active_flow_count, 1)
        flow = device.active_flows[0]
        self.assertEqual((flow.upload_packets, flow.download_packets), (1, 1))
        self.assertEqual(flow.status, "active")

    def test_same_endpoint_from_two_devices_remains_separate(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10"))
        tracker.process(
            replace(
                packet(2, "10.0.10.12", "198.51.100.10"),
                src_mac="02:00:00:00:00:12",
            )
        )
        network = tracker.network_snapshot(now=2)
        self.assertEqual(len(network.devices), 2)
        self.assertEqual(network.active_flow_count, 2)
        by_ip = {device.current_ip: device for device in network.devices}
        self.assertEqual(by_ip["10.0.10.11"].active_flow_count, 1)
        self.assertEqual(by_ip["10.0.10.12"].active_flow_count, 1)
        self.assertEqual(by_ip["10.0.10.11"].active_flows[0].device_ip, "10.0.10.11")
        self.assertEqual(by_ip["10.0.10.12"].active_flows[0].device_ip, "10.0.10.12")

    def test_network_snapshot_groups_recent_flows_per_device(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10", flags=0x02))
        tracker.process(
            packet(
                2,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x12,
            )
        )
        tracker.process(packet(3, "10.0.10.11", "198.51.100.10", flags=0x11))
        tracker.process(
            packet(
                4,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x11,
            )
        )
        tracker.process(
            packet(
                5,
                "10.0.10.12",
                "198.51.100.20",
                sport=50001,
                flags=0x02,
                src_mac="02:00:00:00:00:12",
            )
        )
        tracker.process(
            packet(
                6,
                "198.51.100.20",
                "10.0.10.12",
                sport=443,
                dport=50001,
                flags=0x12,
                src_mac="02:00:00:00:00:01",
                dst_mac="02:00:00:00:00:12",
            )
        )
        tracker.process(
            packet(
                7,
                "10.0.10.12",
                "198.51.100.20",
                sport=50001,
                flags=0x11,
                src_mac="02:00:00:00:00:12",
            )
        )
        tracker.process(
            packet(
                8,
                "198.51.100.20",
                "10.0.10.12",
                sport=443,
                dport=50001,
                flags=0x11,
                src_mac="02:00:00:00:00:01",
                dst_mac="02:00:00:00:00:12",
            )
        )
        by_ip = {
            device.current_ip: device
            for device in tracker.network_snapshot(now=9).devices
        }
        self.assertEqual(len(by_ip["10.0.10.11"].recent_flows), 1)
        self.assertEqual(len(by_ip["10.0.10.12"].recent_flows), 1)
        self.assertEqual(by_ip["10.0.10.11"].recent_flows[0].device_ip, "10.0.10.11")
        self.assertEqual(by_ip["10.0.10.12"].recent_flows[0].device_ip, "10.0.10.12")

    def test_tcp_handshake_and_fin_closure(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10", flags=0x02))
        tracker.process(
            packet(
                2,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x12,
            )
        )
        device = tracker.device_snapshot("10.0.10.11", now=2)
        assert device is not None
        self.assertEqual(device.active_flows[0].status, "established")
        tracker.process(packet(3, "10.0.10.11", "198.51.100.10", flags=0x11))
        tracker.process(
            packet(
                4,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x11,
            )
        )
        device = tracker.device_snapshot("10.0.10.11", now=4)
        assert device is not None
        self.assertEqual(device.active_flow_count, 0)
        self.assertEqual(device.recent_flows[0].status, "closed")

    def test_final_ack_stays_with_just_closed_tcp_flow(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10", flags=0x02))
        tracker.process(
            packet(
                2,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x12,
            )
        )
        tracker.process(packet(3, "10.0.10.11", "198.51.100.10", flags=0x11))
        tracker.process(
            packet(
                4,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x11,
            )
        )
        tracker.process(packet(5, "10.0.10.11", "198.51.100.10", flags=0x10))
        device = tracker.device_snapshot("10.0.10.11", now=5)
        assert device is not None
        self.assertEqual(device.active_flow_count, 0)
        self.assertEqual(device.recent_flows[0].status, "closed")
        self.assertEqual(device.recent_flows[0].upload_packets, 3)

    def test_client_initiated_reconnect_starts_new_generation(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10", flags=0x02))
        tracker.process(
            packet(
                2,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x12,
            )
        )
        tracker.process(packet(3, "10.0.10.11", "198.51.100.10", flags=0x11))
        tracker.process(
            packet(
                4,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x11,
            )
        )
        tracker.process(packet(5, "10.0.10.11", "198.51.100.10", flags=0x02, seq=2000))
        device = tracker.device_snapshot("10.0.10.11", now=5)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.active_flows[0].flow_id, 2)
        self.assertEqual(device.active_flows[0].status, "establishing")
        self.assertEqual(device.recent_flows[0].upload_packets, 2)

    def test_remote_initiated_reconnect_starts_new_generation(self) -> None:
        tracker = TrafficTracker(monitor_config())
        remote_syn = packet(
            1,
            "198.51.100.10",
            "10.0.10.11",
            sport=443,
            dport=50000,
            flags=0x02,
        )
        tracker.process(remote_syn)
        tracker.process(packet(2, "10.0.10.11", "198.51.100.10", flags=0x12))
        tracker.process(replace(remote_syn, timestamp=3, tcp_flags=0x11))
        tracker.process(packet(4, "10.0.10.11", "198.51.100.10", flags=0x11))
        tracker.process(replace(remote_syn, timestamp=5, tcp_sequence=2000))
        device = tracker.device_snapshot("10.0.10.11", now=5)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.active_flows[0].flow_id, 2)
        self.assertEqual(device.active_flows[0].status, "establishing")
        self.assertEqual(device.recent_flows[0].download_packets, 2)

    def test_remote_syn_replaces_incompatible_active_generation(self) -> None:
        tracker = TrafficTracker(monitor_config())
        remote_syn = packet(
            1,
            "198.51.100.10",
            "10.0.10.11",
            sport=443,
            dport=50000,
            flags=0x02,
        )
        tracker.process(remote_syn)
        tracker.process(packet(2, "10.0.10.11", "198.51.100.10", flags=0x12))
        tracker.process(replace(remote_syn, timestamp=3, tcp_sequence=2000))
        device = tracker.device_snapshot("10.0.10.11", now=3)
        assert device is not None
        self.assertEqual(device.active_flows[0].flow_id, 2)
        self.assertEqual(device.recent_flows[0].status, "replaced")

    def test_client_initial_syn_retransmission_after_syn_ack_stays_same_generation(
        self,
    ) -> None:
        tracker = TrafficTracker(monitor_config())
        initial_syn = packet(1, "10.0.10.11", "198.51.100.10", flags=0x02, seq=100)
        tracker.process(initial_syn)
        tracker.process(
            packet(
                2,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x12,
                seq=900,
                ack=101,
            )
        )
        tracker.process(replace(initial_syn, timestamp=3))
        device = tracker.device_snapshot("10.0.10.11", now=3)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.active_flows[0].flow_id, 1)
        self.assertEqual(device.active_flows[0].upload_packets, 2)
        self.assertEqual(device.active_flows[0].status, "established")
        self.assertEqual(device.recent_flows, ())

    def test_remote_initial_syn_retransmission_after_syn_ack_stays_same_generation(
        self,
    ) -> None:
        tracker = TrafficTracker(monitor_config())
        initial_syn = packet(
            1,
            "198.51.100.10",
            "10.0.10.11",
            sport=443,
            dport=50000,
            flags=0x02,
            seq=900,
        )
        tracker.process(initial_syn)
        tracker.process(
            packet(
                2,
                "10.0.10.11",
                "198.51.100.10",
                flags=0x12,
                seq=100,
                ack=901,
            )
        )
        tracker.process(replace(initial_syn, timestamp=3))
        device = tracker.device_snapshot("10.0.10.11", now=3)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.active_flows[0].flow_id, 1)
        self.assertEqual(device.active_flows[0].download_packets, 2)
        self.assertEqual(device.active_flows[0].status, "established")
        self.assertEqual(device.recent_flows, ())

    def test_syn_ack_retransmissions_stay_in_the_active_generation(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10", flags=0x02, seq=100))
        syn_ack = packet(
            2,
            "198.51.100.10",
            "10.0.10.11",
            sport=443,
            dport=50000,
            flags=0x12,
            seq=900,
            ack=101,
        )
        tracker.process(syn_ack)
        tracker.process(replace(syn_ack, timestamp=3))
        device = tracker.device_snapshot("10.0.10.11", now=3)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.active_flows[0].flow_id, 1)
        self.assertEqual(device.active_flows[0].download_packets, 2)
        self.assertEqual(device.recent_flows, ())

        reverse = TrafficTracker(monitor_config())
        reverse.process(
            packet(
                1,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x02,
                seq=900,
            )
        )
        reverse_syn_ack = packet(
            2,
            "10.0.10.11",
            "198.51.100.10",
            flags=0x12,
            seq=100,
            ack=901,
        )
        reverse.process(reverse_syn_ack)
        reverse.process(replace(reverse_syn_ack, timestamp=3))
        reverse_device = reverse.device_snapshot("10.0.10.11", now=3)
        assert reverse_device is not None
        self.assertEqual(reverse_device.active_flow_count, 1)
        self.assertEqual(reverse_device.active_flows[0].flow_id, 1)
        self.assertEqual(reverse_device.active_flows[0].upload_packets, 2)
        self.assertEqual(reverse_device.recent_flows, ())

    def test_tcp_reset_closes_immediately(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10"))
        tracker.process(
            packet(
                2,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x04,
            )
        )
        device = tracker.device_snapshot("10.0.10.11", now=2)
        assert device is not None
        self.assertEqual(device.active_flow_count, 0)
        self.assertEqual(device.recent_flows[0].status, "reset")

    def test_new_syn_replaces_prior_completed_generation_but_retry_does_not(
        self,
    ) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10", flags=0x02))
        tracker.process(packet(2, "10.0.10.11", "198.51.100.10", flags=0x02))
        device = tracker.device_snapshot("10.0.10.11", now=2)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.active_flows[0].upload_packets, 2)

        tracker.process(
            packet(
                3,
                "198.51.100.10",
                "10.0.10.11",
                sport=443,
                dport=50000,
                flags=0x12,
            )
        )
        tracker.process(packet(10, "10.0.10.11", "198.51.100.10", flags=0x02, seq=2000))
        device = tracker.device_snapshot("10.0.10.11", now=10)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.active_flows[0].first_seen, 10)
        self.assertEqual(device.recent_flows[0].status, "replaced")

    def test_protocol_specific_expiry(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(0, "10.0.10.11", "198.51.100.10"))
        tracker.process(
            packet(
                0,
                "10.0.10.11",
                "198.51.100.20",
                protocol="UDP",
                dport=53,
            )
        )
        self.assertEqual(tracker.expire(now=31), 1)
        device = tracker.device_snapshot("10.0.10.11", now=31)
        assert device is not None
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.recent_flows[0].protocol, "UDP")
        self.assertEqual(tracker.expire(now=101), 1)

    def test_closing_tcp_uses_short_timeout(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(0, "10.0.10.11", "198.51.100.10", flags=0x01))
        self.assertEqual(tracker.expire(now=9), 0)
        self.assertEqual(tracker.expire(now=10), 1)

    def test_rates_use_sliding_window(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet(100, "10.0.10.11", "198.51.100.10", ip_bytes=100))
        tracker.process(packet(104, "10.0.10.11", "198.51.100.10", ip_bytes=50))
        device = tracker.device_snapshot("10.0.10.11", now=104)
        assert device is not None
        self.assertEqual(device.upload_bytes_per_second, 30)
        device = tracker.device_snapshot("10.0.10.11", now=105)
        assert device is not None
        self.assertEqual(device.upload_bytes_per_second, 10)

    def test_rate_memory_is_bounded_by_time_buckets(self) -> None:
        tracker = TrafficTracker(monitor_config())
        for _ in range(10_000):
            tracker.process(packet(100.5, "10.0.10.11", "198.51.100.10"))
        state = tracker._devices["10.0.10.11"]
        self.assertEqual(len(state.rate_buckets), 1)

    def test_destination_history_evicts_oldest_at_limit(self) -> None:
        tracker = TrafficTracker(monitor_config(destination_limit=2))
        tracker.process(packet(1, "10.0.10.11", "198.51.100.1"))
        tracker.process(packet(2, "10.0.10.11", "198.51.100.2"))
        tracker.process(packet(3, "10.0.10.11", "198.51.100.3"))
        device = tracker.device_snapshot("10.0.10.11", now=3)
        assert device is not None
        self.assertEqual(
            {destination.address for destination in device.destinations},
            {"198.51.100.2", "198.51.100.3"},
        )

    def test_dns_context_is_labeled_and_expires(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(
            packet(
                100,
                "10.0.10.1",
                "10.0.10.11",
                protocol="UDP",
                sport=53,
                dport=53000,
                dns=(DnsAnswer("example.test", "198.51.100.10"),),
            )
        )
        tracker.process(packet(101, "10.0.10.11", "198.51.100.10"))
        device = tracker.device_snapshot("10.0.10.11", now=101)
        assert device is not None
        matching = next(
            flow for flow in device.active_flows if flow.remote_ip == "198.51.100.10"
        )
        self.assertEqual(matching.dns_name, "example.test")
        device = tracker.device_snapshot("10.0.10.11", now=161)
        assert device is not None
        matching = next(
            flow for flow in device.active_flows if flow.remote_ip == "198.51.100.10"
        )
        self.assertIsNone(matching.dns_name)

    def test_outbound_dns_response_does_not_create_received_context(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(
            packet(
                100,
                "10.0.10.11",
                "224.0.0.251",
                protocol="UDP",
                sport=5353,
                dport=5353,
                dns=(DnsAnswer("client.local", "203.0.113.9"),),
            )
        )
        tracker.process(packet(101, "10.0.10.11", "203.0.113.9"))
        device = tracker.device_snapshot("10.0.10.11", now=101)
        assert device is not None
        matching = next(
            flow for flow in device.active_flows if flow.remote_ip == "203.0.113.9"
        )
        self.assertIsNone(matching.dns_name)

    def test_out_of_order_dns_cannot_replace_newer_received_context(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(
            packet(
                200,
                "10.0.10.1",
                "10.0.10.11",
                protocol="UDP",
                sport=53,
                dport=53000,
                dns=(DnsAnswer("new.example", "198.51.100.10"),),
            ),
            event_time_mode=True,
        )
        tracker.process(
            packet(
                150,
                "10.0.10.1",
                "10.0.10.11",
                protocol="UDP",
                sport=53,
                dport=53000,
                dns=(DnsAnswer("old.example", "198.51.100.10"),),
            ),
            event_time_mode=True,
        )
        tracker.process(
            packet(
                200,
                "10.0.10.11",
                "198.51.100.10",
                protocol="UDP",
                sport=50000,
                dport=443,
            ),
            event_time_mode=True,
        )
        device = tracker.device_snapshot("10.0.10.11", now=200)
        assert device is not None
        destination = next(
            item for item in device.destinations if item.address == "198.51.100.10"
        )
        self.assertEqual(destination.dns_name, "new.example")
        self.assertEqual(tracker.packets_ignored, 1)

    def test_live_backward_dns_packet_is_counted_without_replacing_context(
        self,
    ) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(
            packet(
                200,
                "10.0.10.1",
                "10.0.10.11",
                protocol="UDP",
                sport=53,
                dport=53000,
                dns=(DnsAnswer("new.example", "198.51.100.10"),),
            )
        )
        tracker.process(
            packet(
                150,
                "10.0.10.1",
                "10.0.10.11",
                protocol="UDP",
                sport=53,
                dport=53000,
                dns=(DnsAnswer("old.example", "198.51.100.10"),),
            )
        )
        tracker.process(
            packet(
                200,
                "10.0.10.11",
                "198.51.100.10",
                protocol="UDP",
                sport=50000,
                dport=443,
            )
        )
        device = tracker.device_snapshot("10.0.10.11", now=200)
        assert device is not None
        destination = next(
            item for item in device.destinations if item.address == "198.51.100.10"
        )
        self.assertEqual(destination.dns_name, "new.example")
        self.assertEqual(device.download_packets, 2)
        self.assertEqual(tracker.packets_ignored, 0)

    def test_other_protocol_updates_device_but_not_flow(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(
            packet(
                1,
                "10.0.10.11",
                "198.51.100.10",
                protocol="OTHER",
                sport=None,
                dport=None,
            )
        )
        device = tracker.device_snapshot("10.0.10.11", now=1)
        assert device is not None
        self.assertEqual(device.protocol_packets, {"OTHER": 1})
        self.assertEqual(device.active_flow_count, 0)


if __name__ == "__main__":
    unittest.main()
