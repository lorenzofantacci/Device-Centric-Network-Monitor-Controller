import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from gateway_monitor.capture import PcapFileSource
from gateway_monitor.service import MonitorService
from gateway_monitor.tracker import TrafficTracker
from tests.test_tracker import monitor_config


class FailingSource:
    def run(self, handler, stop_event):  # type: ignore[no-untyped-def]
        raise OSError("capture unavailable")


class ServiceTests(unittest.TestCase):
    def test_processes_pcap_through_normalizer_and_tracker(self) -> None:
        packets = [
            Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:11")
            / IP(src="198.51.100.10", dst="10.0.10.11")
            / UDP(sport=443, dport=50000),
        ]
        packets[0].time = 100
        packets[1].time = 101
        with TemporaryDirectory() as directory:
            path = Path(directory) / "service.pcap"
            wrpcap(str(path), packets)
            tracker = TrafficTracker(monitor_config())
            service = MonitorService(PcapFileSource(path), tracker, run_expiry=False)
            service.start()
            self.assertTrue(service.wait(2))
        status = service.status()
        self.assertTrue(status.capture_completed)
        self.assertEqual(status.packets_seen, 2)
        self.assertEqual(status.packets_normalized, 2)
        self.assertIsNone(status.fatal_error)
        snapshot = tracker.device_snapshot("10.0.10.11", now=101)
        assert snapshot is not None
        self.assertEqual(snapshot.active_flow_count, 1)

    def test_reports_capture_failure_without_inventing_success(self) -> None:
        service = MonitorService(
            FailingSource(), TrafficTracker(monitor_config()), run_expiry=False
        )
        service.start()
        self.assertTrue(service.wait(2))
        status = service.status()
        self.assertFalse(status.capture_completed)
        self.assertIn("capture unavailable", status.fatal_error or "")

    def test_event_time_expiry_makes_replay_lifecycle_deterministic(self) -> None:
        packets = [
            Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443),
            Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
            / IP(src="10.0.10.11", dst="198.51.100.20")
            / UDP(sport=50001, dport=443),
        ]
        packets[0].time = 100
        packets[1].time = 131
        with TemporaryDirectory() as directory:
            path = Path(directory) / "expiry.pcap"
            wrpcap(str(path), packets)
            tracker = TrafficTracker(monitor_config())
            service = MonitorService(
                PcapFileSource(path),
                tracker,
                run_expiry=False,
                event_time_expiry=True,
            )
            service.start()
            self.assertTrue(service.wait(2))
        snapshot = tracker.device_snapshot("10.0.10.11", now=131)
        assert snapshot is not None
        self.assertEqual(len(snapshot.active_flows), 1)
        self.assertEqual(snapshot.active_flows[0].remote_ip, "198.51.100.20")
        self.assertEqual(snapshot.recent_flows[0].status, "expired")


if __name__ == "__main__":
    unittest.main()
