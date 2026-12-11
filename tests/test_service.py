import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from gateway_monitor.capture import CaptureResult, PcapFileSource
from gateway_monitor.service import MonitorService
from gateway_monitor.tracker import TrafficTracker
from tests.test_tracker import monitor_config


class FailingSource:
    def run(self, handler, stop_event):  # type: ignore[no-untyped-def]
        raise OSError("capture unavailable")


class BlockingSource:
    def run(self, handler, stop_event):  # type: ignore[no-untyped-def]
        stop_event.wait(5)
        return CaptureResult(packets_seen=0, stopped=True)


class FlakyExpiryTracker:
    def __init__(self) -> None:
        self.fail = True
        self.calls = 0
        self.refreshes = 0
        self.succeeded = Event()
        self.history = None
        self.analytics = None

    def expire(self) -> None:
        self.calls += 1
        if self.fail:
            raise RuntimeError("expiry unavailable")
        self.succeeded.set()

    def refresh_identities(self) -> int:
        self.refreshes += 1
        return 0


class ServiceTests(unittest.TestCase):
    def test_polls_dnsmasq_leases_and_reports_status(self) -> None:
        packets = [
            Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443)
        ]
        packets[0].time = 100
        with TemporaryDirectory() as directory:
            pcap = Path(directory) / "one.pcap"
            leases = Path(directory) / "dnsmasq.leases"
            wrpcap(str(pcap), packets)
            leases.write_text(
                "2000000000 02:00:00:00:00:11 10.0.10.139 iphone "
                "01:02:00:00:00:00:11\n",
                encoding="utf-8",
            )
            tracker = TrafficTracker(monitor_config())
            service = MonitorService(
                PcapFileSource(pcap),
                tracker,
                run_expiry=False,
                dhcp_lease_file=leases,
                dhcp_poll_seconds=0.01,
            )
            service.start()
            self.assertTrue(service.wait(2))
            deadline = monotonic() + 1
            while service.status().dhcp_last_read_at is None and monotonic() < deadline:
                sleep(0.01)
            status = service.status()
            service.stop()
        self.assertTrue(status.dhcp_enabled)
        self.assertEqual(status.dhcp_active_leases, 1)
        self.assertIsNone(status.dhcp_error)
        devices = tracker.network_snapshot().devices
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].current_ip, "10.0.10.139")
        self.assertEqual(devices[0].dhcp_hostname, "iphone")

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

    def test_expiry_failure_is_reported_and_worker_recovers(self) -> None:
        tracker = FlakyExpiryTracker()
        service = MonitorService(
            BlockingSource(),
            tracker,  # type: ignore[arg-type]
            expiry_poll_seconds=0.01,
        )
        service.start()
        try:
            deadline = monotonic() + 2
            while monotonic() < deadline:
                status = service.status()
                if status.expiry_error and "expiry unavailable" in status.expiry_error:
                    break
                sleep(0.01)
            else:
                self.fail("expiry failure was not reported")
            tracker.fail = False
            self.assertTrue(tracker.succeeded.wait(1))
            deadline = monotonic() + 2
            while monotonic() < deadline:
                if service.status().expiry_error is None:
                    break
                sleep(0.01)
            else:
                self.fail("expiry worker did not recover")
        finally:
            service.stop()
        self.assertGreaterEqual(tracker.calls, 2)
        # Identity claim expiry (leases and packet-sourced currents) runs in
        # the same worker and reconciles policy through its change hook.
        self.assertGreaterEqual(tracker.refreshes, 1)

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

    def test_ignored_tail_packet_advances_replay_snapshot_clock(self) -> None:
        packets = [
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443),
            Ether() / IP(src="192.0.2.1", dst="198.51.100.2") / UDP(sport=1, dport=2),
        ]
        packets[0].time = 100
        packets[1].time = 200
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ignored-tail.pcap"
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
        self.assertEqual(tracker.last_packet_timestamp, 200)
        snapshot = tracker.network_snapshot(now=tracker.last_packet_timestamp)
        self.assertEqual(snapshot.generated_at, 200)
        self.assertEqual(snapshot.active_flow_count, 0)
        self.assertEqual(snapshot.devices[0].upload_bytes_per_second, 0)

    def test_out_of_order_packet_cannot_move_event_time_or_resurrect_state(
        self,
    ) -> None:
        packets = [
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443),
            Ether() / IP(src="192.0.2.1", dst="198.51.100.2") / UDP(sport=1, dport=2),
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.20")
            / UDP(sport=50001, dport=443),
        ]
        packets[0].time = 100
        packets[1].time = 200
        packets[2].time = 150
        with TemporaryDirectory() as directory:
            path = Path(directory) / "out-of-order.pcap"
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
        self.assertEqual(tracker.last_packet_timestamp, 200)
        self.assertEqual(tracker.packets_ignored, 2)
        snapshot = tracker.network_snapshot(now=tracker.last_packet_timestamp)
        self.assertEqual(snapshot.generated_at, 200)
        self.assertEqual(snapshot.active_flow_count, 0)
        self.assertEqual(snapshot.devices[0].upload_packets, 1)
        self.assertEqual(snapshot.devices[0].recent_flows[0].remote_ip, "198.51.100.10")

    def test_live_mode_processes_backward_timestamp_without_losing_traffic(
        self,
    ) -> None:
        packets = [
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443),
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443),
        ]
        packets[0].time = 200
        packets[1].time = 150
        with TemporaryDirectory() as directory:
            path = Path(directory) / "live-backward-time.pcap"
            wrpcap(str(path), packets)
            tracker = TrafficTracker(monitor_config())
            service = MonitorService(
                PcapFileSource(path),
                tracker,
                run_expiry=False,
                event_time_expiry=False,
            )
            service.start()
            self.assertTrue(service.wait(2))
        self.assertEqual(service.status().packets_normalized, 2)
        self.assertEqual(tracker.packets_ignored, 0)
        self.assertEqual(tracker.last_packet_timestamp, 200)
        snapshot = tracker.network_snapshot(now=200)
        self.assertEqual(snapshot.devices[0].upload_packets, 2)
        self.assertEqual(snapshot.devices[0].active_flows[0].upload_packets, 2)
        self.assertEqual(snapshot.devices[0].active_flows[0].last_seen, 200)


if __name__ == "__main__":
    unittest.main()
