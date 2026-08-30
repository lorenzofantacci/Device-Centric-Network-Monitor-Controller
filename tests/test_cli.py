import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from gateway_monitor.cli import _live_capture_failure, main
from gateway_monitor.service import MonitorService
from gateway_monitor.tracker import TrafficTracker
from tests.test_tracker import monitor_config

CONFIG = """
[monitor]
lan_interface = "lan0"
internal_network = "10.0.10.0/24"
gateway_ips = ["10.0.10.1"]
[storage]
database_path = "/tmp/dcnmc-test-state.db"
[nftables]
enabled = false
"""


class FailingSource:
    def run(self, handler, stop_event):  # type: ignore[no-untyped-def]
        raise OSError("capture unavailable")


class CliTests(unittest.TestCase):
    def test_check_config(self) -> None:
        with TemporaryDirectory() as directory:
            config = Path(directory) / "config.toml"
            config.write_text(CONFIG, encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                result = main(["check-config", "--config", str(config)])
        self.assertEqual(result, 0)
        self.assertIn("valid: LAN lan0", output.getvalue())
        self.assertIn("nftables enforcement disabled", output.getvalue())

    def test_replay_outputs_device_flow_json(self) -> None:
        outbound = (
            Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443)
        )
        inbound = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:11")
            / IP(src="198.51.100.10", dst="10.0.10.11")
            / UDP(sport=443, dport=50000)
        )
        outbound.time = 100
        inbound.time = 101
        with TemporaryDirectory() as directory:
            config = Path(directory) / "config.toml"
            pcap = Path(directory) / "traffic.pcap"
            config.write_text(CONFIG, encoding="utf-8")
            wrpcap(str(pcap), [outbound, inbound])
            output = StringIO()
            with redirect_stdout(output):
                result = main(["replay", "--config", str(config), "--pcap", str(pcap)])
        self.assertEqual(result, 0)
        document = json.loads(output.getvalue())
        self.assertEqual(document["validation_kind"], "fixture/PCAP replay")
        device = document["network"]["devices"][0]
        self.assertEqual(device["ip"], "10.0.10.11")
        self.assertEqual(device["active_flow_count"], 1)
        self.assertEqual(device["active_flows"][0]["upload_packets"], 1)
        self.assertEqual(device["active_flows"][0]["download_packets"], 1)

    def test_replay_preserves_zero_as_the_event_timestamp(self) -> None:
        packet = (
            Ether()
            / IP(src="10.0.10.11", dst="198.51.100.10")
            / UDP(sport=50000, dport=443)
        )
        packet.time = 0
        with TemporaryDirectory() as directory:
            config = Path(directory) / "config.toml"
            pcap = Path(directory) / "zero.pcap"
            config.write_text(CONFIG, encoding="utf-8")
            wrpcap(str(pcap), [packet])
            output = StringIO()
            with redirect_stdout(output):
                result = main(["replay", "--config", str(config), "--pcap", str(pcap)])
        self.assertEqual(result, 0)
        document = json.loads(output.getvalue())
        self.assertEqual(document["network"]["generated_at"], 0)

    def test_live_capture_failure_becomes_process_failure(self) -> None:
        service = MonitorService(
            FailingSource(), TrafficTracker(monitor_config()), run_expiry=False
        )
        service.start()
        self.assertTrue(service.wait(2))
        self.assertIn("capture unavailable", _live_capture_failure(service) or "")


if __name__ == "__main__":
    unittest.main()
