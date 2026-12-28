"""Integration checks for identity admission, capture and managed policies."""

import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from ipaddress import IPv6Network
from pathlib import Path

from gateway_monitor.capture import LivePacketSource
from gateway_monitor.config import HistoryConfig
from gateway_monitor.history import HistoryStore
from gateway_monitor.identity import IdentityStore
from gateway_monitor.operator_policy import OperatorStore, Rule
from gateway_monitor.operator_runtime import OperatorRuntime
from gateway_monitor.policy import PolicyManager, PolicyStore
from gateway_monitor.tracker import TrafficTracker
from tests.test_tracker import monitor_config, packet


class IdentityRecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "state.db"

    def lab(self, capacity):
        config = monitor_config(
            ipv6_network=IPv6Network("2001:db8:1::/64"),
            device_capacity=capacity,
            packet_current_address_seconds=2,
        )
        self.identities = IdentityStore(
            self.db,
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
            device_capacity=capacity,
            packet_current_address_seconds=2,
        )
        self.addCleanup(self.identities.close)
        self.store = OperatorStore(self.db)
        self.addCleanup(self.store.close)
        self.policy_store = PolicyStore(self.db)
        self.addCleanup(self.policy_store.close)
        firewall = PolicyManager(
            store=self.policy_store,
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
            identity_store=self.identities,
            controller=None,
        )
        source = LivePacketSource("lan0")
        source.capture_ready = True
        self.runtime = OperatorRuntime(self.store, self.identities, firewall, source)
        self.history = HistoryStore(
            self.db, HistoryConfig(enabled=True), defer_writes=True
        )
        self.addCleanup(self.history.close)
        self.tracker = TrafficTracker(
            config,
            self.identities,
            history=self.history,
            coalesce_identity_updates=True,
        )
        self.addCleanup(self.tracker.close)

    def observe(self, timestamp, host=11):
        return self.tracker.process(
            replace(
                packet(timestamp, f"10.0.10.{host}", "198.51.100.10"),
                src_mac=f"02:00:00:00:00:{host:02x}",
            )
        )

    def test_scheduled_policy_and_group_members_are_protected_at_capacity(self):
        self.lab(2)
        self.observe(10)
        self.observe(11, 12)
        self.tracker.set_device_profile(2, "", "Household")
        self.store.save(Rule(0, "quarantine", 1, "", starts=50))
        self.store.save(Rule(0, "limit", None, "Household", starts=50, download=20))
        self.assertIsNone(self.observe(20, 13))
        self.assertEqual(self.tracker.identity_capacity_skips, 1)
        self.assertEqual(self.identities.groups(), {2: "Household"})
        self.assertEqual(
            {device.device_id for device in self.identities.devices(now=20)}, {1, 2}
        )

    def test_orphans_are_reported_without_stopping_firewall_or_shaping(self):
        self.lab(4)
        self.observe(10)
        self.observe(11, 12)
        invalid = self.store.save(Rule(0, "limit", 90, "", upload=5))
        self.store.save(Rule(0, "quarantine", 91, "", starts=50))
        self.store.save(Rule(0, "quarantine", 1, ""))
        self.store.save(Rule(0, "limit", 2, "", upload=25))
        self.store.put("firewall_enabled", True)
        self.store.put("shaping", {"enabled": True, "ceiling": 100})
        self.runtime._reconcile_shaper = lambda *args: {"verified": True}
        self.runtime.tick(12)
        state = self.runtime.snapshot()
        self.assertEqual(state["effective_blocks"], (1,))
        self.assertEqual([rate["upload_mbps"] for rate in state["rates"]], [25])
        self.assertEqual(
            state["invalid_targets"][0], {"rule_id": invalid, "device_id": 90}
        )
        self.assertEqual(len(state["invalid_targets"]), 2)

    def test_contention_and_churn_preserve_committed_identity_and_flow_history(self):
        self.lab(2)
        self.observe(100)
        self.store.save(Rule(0, "quarantine", 1, "", starts=105))
        self.store.put("firewall_enabled", True)
        self.observe(101, 12)
        self.observe(101.5)
        with ThreadPoolExecutor(max_workers=2) as pool:
            with sqlite3.connect(self.db) as writer:
                writer.execute("BEGIN IMMEDIATE")
                refresh = pool.submit(self.tracker.refresh_identities, now=102)
                self.assertEqual(refresh.result(timeout=1), 0)
                for timestamp in (102, 103, 104):
                    self.assertIsNotNone(
                        pool.submit(self.observe, timestamp).result(timeout=1)
                    )
                self.assertIsNone(pool.submit(self.observe, 104, 13).result(timeout=1))
                diagnostics = self.tracker.diagnostics()["identity"]
                self.assertEqual(diagnostics["pending_touches"], 1)
                self.assertEqual(diagnostics["unaccounted_packets"], 1)
                self.assertEqual(self.identities.device(1, now=104).last_seen, 100)
        self.tracker.refresh_identities(now=105)
        self.assertEqual(self.identities.device(1, now=105).last_seen, 104)
        self.assertIsNotNone(self.observe(105, 13))
        self.runtime.tick(106)
        self.assertEqual(self.runtime.snapshot()["effective_blocks"], (1,))
        self.assertEqual(
            {row["id"] for row in self.tracker.live_summary(106)["devices"]}, {1, 3}
        )
        self.assertIsNone(self.tracker.device_snapshot("10.0.10.12", now=106))
        self.history.flush(106)
        with sqlite3.connect(self.db) as db:
            self.assertIsNotNone(
                db.execute("SELECT 1 FROM flow_history WHERE device_id=2").fetchone()
            )

    def test_churn_bounds_live_state_and_preserves_aggregate_bytes(self):
        self.lab(1)
        offered = 0
        for host in range(11, 23):
            frame = self.observe(host * 3, host)
            self.assertIsNotNone(frame)
            offered += frame.packet.ip_bytes
            self.assertEqual(len(self.tracker.live_summary(host * 3)["devices"]), 1)
        snapshot = self.tracker.network_snapshot(now=67)
        self.assertEqual(len(snapshot.devices), 1)
        self.assertEqual(len(self.tracker._devices), 1)
        self.assertEqual(snapshot.total_upload_bytes, offered)

    def test_ipv6_neighbour_capacity_rejection_keeps_capture_processing(self):
        self.lab(1)
        self.observe(100)
        neighbour = replace(
            packet(101, "2001:db8:1::12", "ff02::1"),
            protocol="ICMPv6",
            ip_version=6,
            src_mac="02:00:00:00:00:12",
            ipv6_neighbor_source=True,
        )
        self.assertIsNone(self.tracker.process(neighbour))
        self.assertEqual(self.tracker.identity_capacity_skips, 1)
        self.assertIsNotNone(self.observe(102))
