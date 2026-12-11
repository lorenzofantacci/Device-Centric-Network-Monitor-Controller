import re
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from werkzeug.security import generate_password_hash

from gateway_monitor.analytics import AnalyticsStore
from gateway_monitor.cli import backup_database
from gateway_monitor.config import AnalyticsConfig
from gateway_monitor.identity import IdentityStore
from gateway_monitor.tracker import TrafficTracker
from gateway_monitor.web import create_app, read_password_hash
from tests.test_tracker import monitor_config, packet
from tests.test_web import policy_manager


class AnalyticsTests(unittest.TestCase):
    def test_cadence_suppresses_routine_ports_and_irregular_connections(self):
        store = AnalyticsStore(":memory:", AnalyticsConfig())
        self.addCleanup(store.close)
        for i, timestamp in enumerate((60, 90, 120, 150, 180, 210, 240)):
            store.completed_connection(
                timestamp, timestamp + 1, 1, "198.51.100.10", 443, 700
            )
            store.completed_connection(
                timestamp, timestamp + 1, 2, "198.51.100.10", 123, 700
            )
            offset = timestamp + i % 2 * 7
            store.completed_connection(offset, offset + 1, 3, "198.51.100.10", 443, 700)
        store.flush(251)
        (event,) = store.events(1)
        self.assertEqual(event["kind"], "periodic_connections")
        self.assertEqual(event["evidence"]["median_interval_seconds"], 30)
        self.assertEqual(store.events(2), [])
        self.assertEqual(store.events(3), [])

    def test_connection_baseline_warms_up_and_flags_a_burst(self):
        store = AnalyticsStore(":memory:", AnalyticsConfig())
        self.addCleanup(store.close)
        for minute in range(1, 10):
            for second in range(4):
                store.new_connection(
                    minute * 60 + second, 1, "198.51.100.10", 443, True
                )
        store.flush(544)
        self.assertEqual(store.events(1), [])
        self.assertEqual(store.profiles(1)[0]["mean"], 4)
        for second in range(24):
            store.new_connection(600 + second, 1, "198.51.100.10", 443, True)
        store.flush(625)
        (event,) = store.events(1)
        self.assertEqual(event["kind"], "connection_rate_anomaly")
        self.assertEqual(event["evidence"]["expected"], 4)

    def test_consistent_backup_does_not_replace_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            src = Path(directory) / "state.db"
            dest = Path(directory) / "backup.db"
            with sqlite3.connect(src) as db:
                db.execute("CREATE TABLE saved(value)")
                db.execute("INSERT INTO saved VALUES (73)")
            backup_database(src, dest)
            with sqlite3.connect(dest) as db:
                self.assertEqual(
                    db.execute("SELECT value FROM saved").fetchone()[0], 73
                )
            with self.assertRaises(FileExistsError):
                backup_database(src, dest)

    def test_aggregate_preserve_and_prune_existing_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE original(value)")
                db.execute("INSERT INTO original VALUES (42)")
            config = replace(AnalyticsConfig(), max_rows=3)
            store = AnalyticsStore(path, config)
            for timestamp in (60, 120, 180, 240):
                store.observe(timestamp, 1, "TCP", "upload", 40, ())
            store.observe(240, 1, "TCP", "download", 80, ())
            store.flush(242)
            series = store.series(242, "1h", 1)["series"]
            self.assertEqual([r["bucket"] for r in series], [120, 180, 240])
            self.assertEqual(series[-1]["download_bytes"], 80)
            self.assertEqual(series[-1]["upload_packets"], 1)
            rolled = store.series(242, "7d", 1)["series"]
            self.assertEqual(rolled[0]["upload_bytes"], 120)
            store.close()
            store = AnalyticsStore(path, config)
            self.assertEqual(store.series(242, "1h", 1)["series"], series)
            with sqlite3.connect(path) as db:
                self.assertEqual(
                    db.execute("SELECT value FROM original").fetchone()[0], 42
                )
            store.close()

    def test_pending_counts_under_concurrent_queries(self):
        store = AnalyticsStore(":memory:", AnalyticsConfig())
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [
                pool.submit(store.observe, 100, 1, "UDP", "upload", 30, ())
                for _ in range(40)
            ]
            pool.submit(store.series, 100, "24h").result()
            for f in futures:
                f.result()
        store.flush(110)
        self.assertEqual(store.series(110, "1h")["series"][0]["upload_bytes"], 1200)
        store.close()

    def test_frequency_and_distinct_target_detectors_and_benign_repeats(self):
        config = replace(
            AnalyticsConfig(),
            scan_threshold=3,
            fanout_threshold=3,
            connection_threshold=6,
        )
        store = AnalyticsStore(":memory:", config)
        for i in range(5):
            store.new_connection(i + 60, 1, "198.51.100.10", 443, True)
        store.flush(66)
        self.assertEqual(store.events(1), [])
        for i in range(3):
            store.new_connection(i + 120, 2, f"198.51.100.{i + 1}", 80, True)
            store.new_connection(i + 120, 3, "198.51.100.10", i + 1, True)
        store.flush(130)
        self.assertEqual(
            {row["kind"] for row in store.events(2)},
            {"horizontal_scan_pattern", "destination_fanout"},
        )
        event = store.events(3)[0]
        self.assertEqual(event["kind"], "vertical_scan_pattern")
        self.assertEqual(event["confidence"], "low")
        self.assertTrue(store.disposition(event["event_id"], "acknowledged"))
        self.assertEqual(store.events(3)[0]["disposition"], "acknowledged")
        store.close()


class TrackerOwnershipTests(unittest.TestCase):
    def test_live_expiry_defers_repeat_identity_write_under_sqlite_contention(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "state.db"
            config = monitor_config()
            identities = IdentityStore(
                db,
                internal_network=config.internal_network,
                gateway_ips=config.gateway_ips,
            )
            self.addCleanup(identities.close)
            tracker = TrafficTracker(config, identities, coalesce_identity_updates=True)
            self.addCleanup(tracker.close)
            tracker.process(packet(100, "10.0.10.11", "198.51.100.10"))
            tracker.process(packet(101, "10.0.10.11", "198.51.100.10"))
            with ThreadPoolExecutor(max_workers=1) as pool:
                with sqlite3.connect(db) as writer:
                    writer.execute("BEGIN IMMEDIATE")
                    pool.submit(tracker.expire, 102).result(timeout=1)
                    self.assertEqual(identities.device(1).last_seen, 100)
                tracker.expire(103)
            self.assertEqual(identities.device(1).last_seen, 101)

    def test_live_identity_coalescing_persists_last_seen_and_flushes_before_reuse(self):
        config = monitor_config()
        first_mac, second_mac = "02:00:00:00:00:01", "02:00:00:00:00:02"
        store = IdentityStore(
            ":memory:",
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
        )
        self.addCleanup(store.close)
        tracker = TrafficTracker(config, store, coalesce_identity_updates=True)
        self.addCleanup(tracker.close)

        def observe(timestamp, mac):
            tracker.process(
                replace(packet(timestamp, "10.0.10.11", "198.51.100.10"), src_mac=mac)
            )

        observe(1, first_mac)
        observe(2, first_mac)
        self.assertEqual(store.device(1, now=2).last_seen, 1)
        self.assertEqual(tracker.live_summary(2)["devices"][0]["last_seen"], 2)
        observe(3, second_mac)
        self.assertEqual(store.device(1, now=3).last_seen, 2)
        self.assertIsNone(store.device(1, now=3).current_ip)
        self.assertEqual(store.device(2, now=3).current_ip, "10.0.10.11")
        observe(4, second_mac)
        tracker.close()
        self.assertEqual(store.device(2, now=4).last_seen, 4)

    def test_snapshots_do_not_commit_pending_identity_touches(self):
        config = monitor_config()
        store = IdentityStore(
            ":memory:",
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
        )
        self.addCleanup(store.close)
        tracker = TrafficTracker(config, store, coalesce_identity_updates=True)
        self.addCleanup(tracker.close)
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10"))
        tracker.process(packet(2, "10.0.10.11", "198.51.100.10"))
        self.assertEqual(store.device(1, now=2).last_seen, 1)

        tracker.network_snapshot(now=2)
        tracker.device_snapshot(1, now=2)
        self.assertEqual(store.device(1, now=2).last_seen, 1)

        tracker.expire(3)
        self.assertEqual(store.device(1, now=3).last_seen, 2)

    def test_coalesced_previous_owner_touch_cannot_reclaim_reassigned_address(self):
        config = monitor_config()
        store = IdentityStore(
            ":memory:",
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
        )
        self.addCleanup(store.close)
        tracker = TrafficTracker(config, store, coalesce_identity_updates=True)
        self.addCleanup(tracker.close)
        first_mac, second_mac = "02:00:00:00:00:01", "02:00:00:00:00:02"

        tracker.process(
            replace(packet(1, "10.0.10.11", "198.51.100.10"), src_mac=first_mac)
        )
        # The previous owner's identity touch is pending at this point; the
        # DHCP lease ingest flushes it and then authoritatively reassigns the
        # address to the second MAC.
        tracker.ingest_dnsmasq_text(
            f"{int(time.time()) + 3600} {second_mac} 10.0.10.11 phone 01:x\n",
            now=2,
        )
        self.assertEqual(store.device_for_ip("10.0.10.11").mac, second_mac)

        # Further frames from the previous owner must not steal the reassigned
        # lease back through either the direct or the flushed coalesced path.
        tracker.process(
            replace(packet(3, "10.0.10.11", "198.51.100.10"), src_mac=first_mac)
        )
        tracker.expire(4)
        self.assertEqual(store.device_for_ip("10.0.10.11").mac, second_mac)
        self.assertIsNone(store.device(1, now=4).current_ip)

    def test_spoofed_mac_flood_cannot_grow_identity_state_unbounded(self):
        config = monitor_config()
        store = IdentityStore(
            ":memory:",
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
            device_capacity=4,
            packet_current_address_seconds=0,
        )
        self.addCleanup(store.close)
        tracker = TrafficTracker(config, store)
        self.addCleanup(tracker.close)
        for index in range(50):
            tracker.process(
                replace(
                    packet(100 + index, f"10.0.10.{10 + index}", "198.51.100.10"),
                    src_mac=f"02:00:00:00:{index // 256:02x}:{index % 256:02x}",
                )
            )
        self.assertEqual(store._device_count(), 4)
        self.assertEqual(tracker.identity_capacity_skips, 46)
        # Every device still holds its packet-sourced current claim because
        # the horizon is disabled; nothing was pruned to admit the flood.
        self.assertEqual(store.pruned_devices_total, 0)

    def test_internal_connection_closed_once_external_connection_kept(self):
        config = monitor_config()
        owned = TrafficTracker(config)
        owned.close()
        owned.close()
        with self.assertRaises(sqlite3.ProgrammingError):
            owned.identity_store.groups()
        supplied = IdentityStore(
            ":memory:",
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
        )
        TrafficTracker(config, supplied).close()
        self.assertEqual(supplied.groups(), {})
        supplied.close()

    def test_capacity_evicts_least_recent_flow_and_preserves_accounting(self):
        tracker = TrafficTracker(replace(monitor_config(), max_active_flows=1))
        tracker.process(packet(1, "10.0.10.11", "198.51.100.10"))
        tracker.process(packet(2, "10.0.10.11", "198.51.100.20"))
        device = tracker.device_snapshot(1, now=2)
        self.assertEqual(device.active_flow_count, 1)
        self.assertEqual(device.recent_flows[0].status, "capacity")
        self.assertEqual(device.upload_packets, 2)
        self.assertEqual(tracker.diagnostics()["flow_evictions"], 1)
        tracker.close()


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.analytics = AnalyticsStore(":memory:", AnalyticsConfig())
        self.now = time.time()
        self.tracker = TrafficTracker(monitor_config(), analytics=self.analytics)
        self.tracker.process(packet(self.now, "10.0.10.11", "198.51.100.11"))
        self.analytics.flush(self.now)
        self.policy, self.store = policy_manager(None)

    def tearDown(self):
        self.tracker.close()
        self.store.close()
        self.analytics.close()

    def test_host_authentication_csrf_and_profiles(self):
        password = "fixture-passphrase-123"
        password_hash = generate_password_hash(password, method="scrypt:32768:8:1")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hash"
            path.write_text(password_hash)
            self.assertEqual(read_password_hash(path), password_hash)
        app = create_app(self.tracker, self.policy, password_hash=password_hash)
        client = app.test_client()
        self.assertEqual(
            client.get("/", headers={"Host": "example.test"}).status_code, 400
        )
        self.assertEqual(client.get("/api/live").status_code, 401)
        self.assertEqual(client.get("/healthz").json, {"ok": True})
        self.assertEqual(
            client.post("/login", data={"password": password}).status_code, 400
        )
        token = re.search(rb'name="_csrf" value="([^"]+)"', client.get("/login").data)[
            1
        ]
        signed_in = client.post(
            "/login", data={"password": password, "_csrf": token.decode()}
        )
        self.assertEqual(signed_in.status_code, 303)
        device_page = client.get("/devices/1")
        updated = re.search(rb'name="_csrf" value="([^"]+)"', device_page.data)[1]
        self.assertNotEqual(token, updated)
        response = client.post(
            "/devices/1/profile",
            data={
                "alias": "Desk",
                "group": "Work",
                "_csrf": updated.decode(),
            },
        )
        self.assertEqual(response.status_code, 303)
        live = client.get("/api/live?device=1").json
        self.assertEqual(live["devices"][0]["name"], "Desk")
        self.assertEqual(live["devices"][0]["group"], "Work")
        self.assertEqual(live["devices"][0]["state"], "active")
        self.assertEqual(
            client.post("/logout", data={"_csrf": updated.decode()}).status_code, 303
        )
        self.assertEqual(client.get("/api/live").status_code, 401)

    def test_traffic_series_and_bounded_export_inputs(self):
        client = create_app(self.tracker, self.policy).test_client()
        csv = client.get("/api/traffic?device=1&window=1h&format=csv")
        self.assertEqual(csv.mimetype, "text/csv")
        self.assertIn(b"upload_bytes", csv.data)
        for path in (
            "/api/traffic?window=bad",
            "/api/live?device=999999999999999999999",
        ):
            self.assertEqual(client.get(path).status_code, 400)
