import unittest
from pathlib import Path
from threading import Event

from gateway_monitor.capture import PcapFileSource
from gateway_monitor.packet import normalize_packet
from gateway_monitor.tracker import TrafficTracker
from tests.test_tracker import monitor_config

FIXTURE = Path(__file__).parent / "fixtures" / "reference.pcap"


class ReferenceFixtureTests(unittest.TestCase):
    def test_committed_fixture_reconstructs_two_isolated_devices(self) -> None:
        tracker = TrafficTracker(monitor_config())

        def process(raw_packet) -> None:  # type: ignore[no-untyped-def]
            normalized = normalize_packet(raw_packet)
            assert normalized is not None
            tracker.process(normalized)

        result = PcapFileSource(FIXTURE).run(process, Event())
        self.assertEqual(result.packets_seen, 12)
        snapshot = tracker.network_snapshot(now=1_700_000_001.3)
        self.assertEqual(len(snapshot.devices), 2)

        client_a = next(
            device for device in snapshot.devices if device.ip == "10.0.10.11"
        )
        client_b = next(
            device for device in snapshot.devices if device.ip == "10.0.10.12"
        )
        self.assertEqual((client_a.upload_packets, client_a.download_packets), (4, 4))
        self.assertEqual(client_a.active_flow_count, 1)  # DNS/UDP timeout not reached
        self.assertEqual(client_a.recent_flows[0].status, "closed")
        self.assertEqual(client_a.recent_flows[0].dns_name, "example.test")

        self.assertEqual((client_b.upload_packets, client_b.download_packets), (2, 2))
        self.assertEqual(client_b.active_flow_count, 2)
        same_endpoint = [
            flow
            for flow in client_b.active_flows
            if flow.remote_ip == "198.51.100.10" and flow.remote_port == 443
        ]
        self.assertEqual(len(same_endpoint), 1)
        self.assertEqual(same_endpoint[0].device_port, 50000)


if __name__ == "__main__":
    unittest.main()
