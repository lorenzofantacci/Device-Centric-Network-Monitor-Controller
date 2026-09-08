"""Opt-in real library tests: DCNMC_NDPI_SHIM must name the compiled adapter."""

import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.utils import wrpcap

from gateway_monitor.capture import PcapFileSource
from gateway_monitor.classification import NdpiClassifier
from gateway_monitor.service import MonitorService
from gateway_monitor.tracker import TrafficTracker
from tests.test_tracker import monitor_config
from tools.generate_classification_pcap import packets

SHIM = os.environ.get("DCNMC_NDPI_SHIM")


@unittest.skipUnless(SHIM, "set DCNMC_NDPI_SHIM for real nDPI 5.0 integration")
class NativeTests(unittest.TestCase):
    def replay(self):
        backend = NdpiClassifier(Path(SHIM))
        self.assertIsNone(backend.error)
        tracker = TrafficTracker(monitor_config(), classifier=backend)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "controlled.pcap"
            wrpcap(str(path), packets())
            service = MonitorService(
                PcapFileSource(path), tracker, run_expiry=False, event_time_expiry=True
            )
            service.start()
            self.assertTrue(service.wait(10))
            self.assertIsNone(service.status().fatal_error)
        snapshot = tracker.network_snapshot(now=tracker.last_packet_timestamp).as_dict()
        self.assertEqual(backend.status()["native_states"], 0)
        self.assertEqual(backend.status()["failures"], 0)
        tracker.close()
        tracker.close()
        return snapshot

    def test_controlled_dns_http_unknown_and_deterministic_replay(self):
        snapshot = self.replay()
        device = snapshot["devices"][0]
        flows = device["active_flows"] + device["recent_flows"]
        names = {f["classification"]["application_protocol"] for f in flows}
        self.assertIn("HTTP", names)
        self.assertIn("DNS", names)
        unknown = next(f for f in flows if f["remote_port"] == 59999)
        self.assertIsNone(unknown["classification"]["application_protocol"])
        http = next(f for f in flows if f["remote_port"] == 80)
        self.assertEqual(http["dns_name"], "example.test")
        self.assertEqual(http["classification"]["confidence"], "DPI")
        self.assertEqual(http["upload_packets"], 3)
        self.assertEqual(http["download_packets"], 2)
        self.assertNotIn("GET /", json.dumps(snapshot))
        self.assertEqual(snapshot, self.replay())

    def test_allocation_cleanup_capacity_and_malformed_input(self):
        backend = NdpiClassifier(Path(SHIM), max_flows=1)
        self.assertIsNone(backend.error)
        from scapy.layers.inet import IP

        row = packets()[2]
        first = backend.observe(1, bytes(row[IP]), float(row.time))
        self.assertFalse(first.finalized)
        result = backend.observe(2, bytes(row[IP]), float(row.time))
        self.assertEqual(result.finalization_reason, "capacity_limit")
        backend.finalize(1, "replaced")
        self.assertEqual(backend.status()["native_states"], 0)
        result = backend.observe(3, b"bad", 0)
        self.assertEqual(result.state, "error")
        self.assertEqual(backend.status()["native_states"], 0)
        backend.close()

    def test_packet_budget_repeated_finalization_and_shutdown(self):
        from scapy.layers.inet import IP

        backend = NdpiClassifier(Path(SHIM), max_packets=1)
        row = packets()[2]
        for flow_id in range(1000):
            value = backend.observe(flow_id, bytes(row[IP]), float(row.time))
            self.assertTrue(value.finalized)
            self.assertEqual(value.finalization_reason, "packet_limit")
            self.assertIsNone(value.application_protocol)
            self.assertEqual(backend.status()["native_states"], 0)
        self.assertEqual(backend.status()["completed_unclassified"], 1000)
        self.assertEqual(backend.status()["failures"], 0)
        backend.close()

    def test_real_completed_history_survives_reopen(self):
        from scapy.layers.inet import IP

        from gateway_monitor.config import HistoryConfig
        from gateway_monitor.history import HistoryStore
        from gateway_monitor.identity import IdentityStore
        from gateway_monitor.packet import normalize_packet

        config = monitor_config()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "native.db"
            identity = IdentityStore(
                path,
                internal_network=config.internal_network,
                gateway_ips=config.gateway_ips,
            )
            history = HistoryStore(path, HistoryConfig())
            tracker = TrafficTracker(
                config, identity, history=history, classifier=NdpiClassifier(Path(SHIM))
            )
            for raw in packets():
                # Roundtrip finalizes Scapy lengths/DNS counts, as a real capture does.
                from scapy.layers.l2 import Ether

                decoded = Ether(bytes(raw))
                decoded.time = raw.time
                tracker.process(
                    normalize_packet(decoded),
                    event_time_mode=True,
                    l3_bytes=bytes(decoded[IP]),
                )
            tracker.close()
            rows = history.recent(1)
            http = next(row for row in rows if row["remote_port"] == 80)
            self.assertEqual(http["classification"]["application_protocol"], "HTTP")
            self.assertEqual(http["dns_name"], "example.test")
            self.assertEqual(http["upload_bytes"], 179)
            self.assertEqual(http["download_bytes"], 120)
            history.close()
            reopened = HistoryStore(path, HistoryConfig())
            self.assertEqual(reopened.recent(1), rows)
            reopened.close()
            identity.close()
            self.assertNotIn(b"GET / HTTP", path.read_bytes())
            self.assertNotIn(b"User-Agent", path.read_bytes())
