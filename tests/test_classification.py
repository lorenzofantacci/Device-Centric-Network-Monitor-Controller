import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from gateway_monitor.classification import Classification, NdpiClassifier
from gateway_monitor.config import AppConfig, ConfigurationError, HistoryConfig
from gateway_monitor.history import HistoryStore
from gateway_monitor.identity import IdentityStore
from gateway_monitor.packet import normalize_packet
from gateway_monitor.policy import PolicyManager, PolicyStore
from gateway_monitor.tracker import TrafficTracker
from gateway_monitor.web import create_app
from tests.test_tracker import monitor_config


class FakeClassifier:
    def __init__(self):
        self.calls = []
        self.live = set()
        self.freed = []
        self.fail = False

    def observe(self, flow_id, packet, timestamp):
        self.live.add(flow_id)
        self.calls.append((flow_id, timestamp))
        if self.fail:
            raise RuntimeError("PRIVATE_PAYLOAD_DO_NOT_EXPORT")
        return Classification(
            engine="fake",
            version="test",
            application_protocol="HTTP" if len(self.calls) > 1 else None,
            state="partial",
        )

    def finalize(self, flow_id, reason):
        self.live.discard(flow_id)
        self.freed.append((flow_id, reason))
        return Classification(
            engine="fake",
            version="test",
            application_protocol="HTTP",
            state="partial",
            finalized=True,
            finalization_reason=reason,
        )

    def status(self):
        return {"enabled": True, "healthy": True, "backend": "fake"}

    def close(self):
        self.live.clear()


def packet(
    timestamp=100,
    protocol="TCP",
    flags="S",
    sequence=1,
    client="10.0.10.11",
    remote="198.51.100.10",
    reverse=False,
):
    ip = IP(src=remote if reverse else client, dst=client if reverse else remote)
    ports = dict(sport=80 if reverse else 50000, dport=50000 if reverse else 80)
    transport = (
        TCP(**ports, flags=flags, seq=sequence) if protocol == "TCP" else UDP(**ports)
    )
    raw = (
        Ether(
            src="02:00:00:00:00:01" if reverse else "02:00:00:00:00:11",
            dst="02:00:00:00:00:11" if reverse else "02:00:00:00:00:01",
        )
        / ip
        / transport
    )
    raw.time = timestamp
    return normalize_packet(raw)


class ClassificationTests(unittest.TestCase):
    def test_disabled_preserves_accounting(self):
        tracker = TrafficTracker(monitor_config())
        tracker.process(packet())
        flow = tracker.device_snapshot("10.0.10.11", now=100).active_flows[0]
        self.assertEqual(flow.upload_bytes, 40)
        self.assertEqual(flow.classification.engine, "disabled")
        self.assertTrue(tracker.diagnostics()["classification"]["healthy"])

    def test_missing_library_degrades_without_losing_accounting(self):
        backend = NdpiClassifier(Path("/no/such/lib.so"))
        tracker = TrafficTracker(monitor_config(), classifier=backend)
        tracker.process(packet())
        self.assertFalse(tracker.diagnostics()["classification"]["healthy"])
        self.assertEqual(tracker.device_snapshot(1, now=100).upload_packets, 1)
        tracker.close()
        tracker.close()

    def test_same_flow_evolves_and_tcp_generation_frees(self):
        backend = FakeClassifier()
        tracker = TrafficTracker(monitor_config(), classifier=backend)
        tracker.process(packet())
        self.assertIsNone(
            tracker.device_snapshot(1, now=100)
            .active_flows[0]
            .classification.application_protocol
        )
        tracker.process(packet(101, flags="SA", reverse=True))
        self.assertEqual(
            tracker.device_snapshot(1, now=101)
            .active_flows[0]
            .classification.application_protocol,
            "HTTP",
        )
        tracker.process(packet(102, sequence=200))
        self.assertEqual([x[0] for x in backend.calls], [1, 1, 2])
        self.assertEqual(backend.freed, [(1, "replaced")])
        tracker.close()
        self.assertEqual(backend.live, set())

    def test_udp_expiry_and_event_clock(self):
        backend = FakeClassifier()
        tracker = TrafficTracker(monitor_config(), classifier=backend)
        tracker.process(packet(100, protocol="UDP"), event_time_mode=True)
        tracker.process(packet(90, protocol="UDP"), event_time_mode=True)
        tracker.process(packet(131, protocol="UDP"), event_time_mode=True)
        self.assertEqual(backend.calls, [(1, 100), (2, 131)])
        self.assertEqual(backend.freed, [(1, "expired")])
        tracker.finish_classification()
        self.assertEqual(backend.live, set())
        self.assertEqual(tracker.device_snapshot(1, now=131).active_flow_count, 1)
        tracker.close()
        self.assertEqual(len(backend.freed), 2)

    def test_boundary_exception_redacted_and_cleanup(self):
        backend = FakeClassifier()
        backend.fail = True
        tracker = TrafficTracker(monitor_config(), classifier=backend)
        tracker.process(packet())
        self.assertFalse(tracker.diagnostics()["classification"]["healthy"])
        self.assertNotIn("PRIVATE_PAYLOAD", json.dumps(tracker.diagnostics()))
        self.assertEqual(backend.live, set())
        self.assertEqual(tracker.device_snapshot(1, now=100).upload_packets, 1)

    def test_rst_retransmission_does_not_recreate_native_state(self):
        backend = FakeClassifier()
        tracker = TrafficTracker(monitor_config(), classifier=backend)
        tracker.process(packet())
        tracker.process(packet(101, flags="R"))
        tracker.process(packet(102, flags="A"))
        self.assertEqual(len(backend.calls), 2)
        self.assertEqual(backend.freed, [(1, "reset")])
        self.assertEqual(
            tracker.device_snapshot(1, now=102).recent_flows[0].upload_packets, 3
        )

    def test_strict_config(self):
        raw = {
            "monitor": {
                "lan_interface": "lan0",
                "internal_network": "10.0.10.0/24",
                "gateway_ips": ["10.0.10.1"],
            }
        }
        for section, key, value in (
            ("classification", "enabled", "yes"),
            ("classification", "library_path", "relative"),
            ("classification", "max_flows", True),
            ("classification", "max_packets", 256),
            ("classification", "backend", "wrong"),
            ("history", "retention_days", 0),
            ("history", "max_rows", 1000001),
            ("history", "enabled", 1),
            ("history", "unknown", 1),
        ):
            with self.subTest(section=section, key=key):
                with self.assertRaises(ConfigurationError):
                    AppConfig.from_mapping({**raw, section: {key: value}})
        config = AppConfig.from_mapping({**raw, "classification": {"enabled": True}})
        self.assertTrue(config.classification.enabled)
        self.assertTrue(config.history.enabled)


class HistoryTests(unittest.TestCase):
    def test_migration_identity_ip_change_policy_restart_and_no_payload(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            config = monitor_config()
            identities = IdentityStore(
                path,
                internal_network=config.internal_network,
                gateway_ips=config.gateway_ips,
            )
            policies = PolicyStore(path)
            tracker = TrafficTracker(config, identities)
            tracker.process(packet())
            before = identities.devices(now=100)[0]
            policies.set_logical_device_blocked(before.device_id, True)
            policies.set_logical_destination_blocked(
                before.device_id, "198.51.100.99", True
            )
            # Existing v1.1 DB has no history schema, and identity must survive DDL.
            history = HistoryStore(path, HistoryConfig())
            tracker.history = history
            tracker.classifier = FakeClassifier()
            dns = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:11")
                / IP(src="10.0.10.1", dst="10.0.10.11")
                / UDP(sport=53, dport=50001)
                / DNS(
                    qr=1,
                    ancount=1,
                    qd=DNSQR(qname="example.test"),
                    an=DNSRR(rrname="example.test", rdata="198.51.100.10"),
                )
            )
            dns.time = 101
            tracker.process(normalize_packet(dns))
            tracker.process(packet(102, flags="R"))
            tracker.process(packet(103, flags="A"))
            tracker.process(packet(104, client="10.0.10.12"))
            tracker.close()
            rows = history.recent(before.device_id)
            first = next(row for row in rows if row["flow_id"] == 1)
            self.assertEqual(first["device_ip"], "10.0.10.11")
            self.assertEqual(first["upload_packets"], 3)
            self.assertEqual(first["dns_name"], "example.test")
            self.assertEqual(first["classification"]["application_protocol"], "HTTP")
            self.assertEqual(len(identities.devices(now=104)), 1)
            self.assertEqual(identities.devices(now=104)[0].stable_id, before.stable_id)
            self.assertEqual(identities.devices(now=104)[0].current_ip, "10.0.10.12")
            history.close()
            reopened = HistoryStore(path, HistoryConfig())
            self.assertEqual(reopened.recent(before.device_id), rows)
            self.assertNotIn("payload", json.dumps(rows))
            self.assertNotIn("l3_bytes", json.dumps(rows))
            self.assertEqual(policies.blocked_logical_devices(), (before.device_id,))
            self.assertEqual(
                policies.blocked_logical_destinations(),
                ((before.device_id, "198.51.100.99"),),
            )
            reopened.close()
            policies.close()
            identities.close()

    def test_retention_upsert_and_dns_snapshot_survives_expiry(self):
        history = HistoryStore(":memory:", HistoryConfig(max_rows=2, retention_days=1))
        tracker = TrafficTracker(
            monitor_config(), classifier=FakeClassifier(), history=history
        )
        for n in range(3):
            tracker.process(packet(100 + n * 2, sequence=n + 1))
            tracker.process(packet(101 + n * 2, flags="R"))
        self.assertEqual(len(history.recent(1)), 2)
        tracker.process(packet(106, flags="A"))
        self.assertEqual(len(history.recent(1)), 2)
        self.assertEqual(history.recent(1)[0]["upload_packets"], 3)
        history.prune(90000)
        self.assertEqual(history.recent(1), ())
        history.close()

    def test_sqlite_failure_is_visible(self):
        history = HistoryStore(":memory:", HistoryConfig())
        tracker = TrafficTracker(monitor_config(), history=history)
        history._db.execute("PRAGMA query_only=ON")
        tracker.process(packet())
        tracker.process(packet(101, flags="R"))
        self.assertFalse(tracker.diagnostics()["history"]["healthy"])
        self.assertEqual(tracker.device_snapshot(1, now=101).upload_packets, 2)
        history.close()

    def test_live_history_keeps_completed_flows_pending_until_write_lock_releases(self):
        import sqlite3

        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            history = HistoryStore(path, HistoryConfig(), defer_writes=True)
            self.addCleanup(history.close)
            tracker = TrafficTracker(monitor_config(), history=history)
            self.addCleanup(tracker.close)
            with sqlite3.connect(path) as writer:
                writer.execute("BEGIN IMMEDIATE")
                tracker.process(packet())
                tracker.process(packet(101, flags="R"))
                history.flush(101)
                self.assertEqual(history.status()["pending"], 1)
                self.assertFalse(history.status()["healthy"])
                self.assertEqual(history.recent(1), ())
            history.flush(102)
            self.assertEqual(history.status()["pending"], 0)
            self.assertTrue(history.status()["healthy"])
            self.assertEqual(len(history.recent(1)), 1)

    def test_ui_separates_evidence_and_persistent_links(self):
        history = HistoryStore(":memory:", HistoryConfig())
        tracker = TrafficTracker(
            monitor_config(), classifier=FakeClassifier(), history=history
        )
        tracker.process(packet())
        tracker.process(packet(101, flags="R"))
        tracker.process(packet(102, sequence=200))
        store = PolicyStore(":memory:")
        config = monitor_config()
        manager = PolicyManager(
            store=store,
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
            controller=None,
        )
        client = create_app(tracker, manager, now_provider=lambda: 102).test_client()
        page = client.get("/devices/1").get_data(as_text=True)
        for value in (
            "nDPI master protocol",
            "DNS context",
            "Persistent completed",
            "Confidence",
            "10.0.10.11",
            "HTTP",
        ):
            self.assertIn(value, page)
        row = history.recent(1)[0]
        self.assertEqual(
            client.get(f"/devices/1/history/{row['history_id']}").status_code, 200
        )
        self.assertEqual(
            client.get(f"/devices/2/history/{row['history_id']}").status_code, 404
        )
        self.assertEqual(client.get("/healthz").status_code, 200)
        tracker.classifier_error = "RuntimeError"
        self.assertEqual(client.get("/healthz").status_code, 503)
        tracker.close()
        history.close()
        store.close()


class TransientInputTests(unittest.TestCase):
    def test_input_serialization_failure_does_not_break_accounting(self):
        from unittest.mock import patch

        from gateway_monitor.capture import CaptureResult
        from gateway_monitor.service import MonitorService

        class Source:
            def run(self, handler, stop_event):
                raw = (
                    Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
                    / IP(src="10.0.10.11", dst="198.51.100.10")
                    / UDP()
                )
                raw.time = 100
                handler(raw)
                return CaptureResult(1, False)

        tracker = TrafficTracker(monitor_config(), classifier=FakeClassifier())
        service = MonitorService(Source(), tracker, run_expiry=False)
        with patch("gateway_monitor.service.outer_ipv4_layer", side_effect=ValueError):
            service.start()
            self.assertTrue(service.wait(2))
        self.assertIsNone(service.status().fatal_error)
        self.assertEqual(service.status().packets_normalized, 1)
        self.assertEqual(tracker.device_snapshot(1, now=100).upload_packets, 1)
        tracker.close()
