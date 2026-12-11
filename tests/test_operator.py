import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from gateway_monitor.capture import CaptureLossInterval, LivePacketSource
from gateway_monitor.fingerprint import vendor_for_mac
from gateway_monitor.operator_policy import (
    OperatorStore,
    Rule,
    resolve,
    rule_revision,
    utc_input,
)
from gateway_monitor.operator_runtime import OperatorRuntime
from gateway_monitor.shaping import DeviceRate, ShapingPlan
from gateway_monitor.tracker import TrafficTracker
from gateway_monitor.web import create_app
from tests.test_tracker import monitor_config, packet
from tests.test_web import policy_manager


class OperatorTests(unittest.TestCase):
    def test_system_history_retains_loss_intervals_after_recovery_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "state.db"
            tracker = TrafficTracker(monitor_config())
            self.addCleanup(tracker.close)
            policies, policy_store = policy_manager(None)
            self.addCleanup(policy_store.close)
            source = LivePacketSource("lan0")
            store = OperatorStore(database)
            runtime = OperatorRuntime(store, tracker.identity_store, policies, source)
            for start, dropped in ((100, 3), (110, 7)):
                source.last_capture_loss = CaptureLossInterval(
                    start, start + 1, 100, dropped
                )
                runtime.tick(start + 1)
            store.close()

            store = OperatorStore(database)
            self.addCleanup(store.close)
            runtime = OperatorRuntime(
                store, tracker.identity_store, policies, LivePacketSource("lan0")
            )
            app = create_app(tracker, policies, csrf_token="token", operator=runtime)
            response = app.test_client().get("/system")
            self.assertIn(b"7 of 100", response.data)
            self.assertIn(b"3 of 100", response.data)

    def test_locked_policy_write_returns_retryable_error_without_saving(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "state.db"
            tracker = TrafficTracker(monitor_config())
            self.addCleanup(tracker.close)
            policies, policy_store = policy_manager(None)
            self.addCleanup(policy_store.close)
            store = OperatorStore(database)
            self.addCleanup(store.close)
            runtime = OperatorRuntime(
                store, tracker.identity_store, policies, LivePacketSource("lan0")
            )
            app = create_app(tracker, policies, csrf_token="token", operator=runtime)
            client = app.test_client()
            change = {"_csrf": "token", "action": "group", "name": "Test group"}
            with sqlite3.connect(database) as writer:
                writer.execute("BEGIN IMMEDIATE")
                response = client.post("/operator", data=change)
                self.assertEqual(response.status_code, 503)
                self.assertIn(b"Policy change was not saved", response.data)
                self.assertEqual(response.headers["Retry-After"], "1")
                self.assertEqual(store.get("groups", []), [])
            self.assertEqual(client.post("/operator", data=change).status_code, 303)
            self.assertEqual(store.get("groups"), ["Test group"])

    def test_schedule_specificity_priority_and_quarantine(self):
        rules = (
            Rule(1, "limit", None, "Kids", priority=30, upload=10, download=20),
            Rule(2, "limit", 1, "", priority=30, upload=0),
            Rule(3, "limit", 1, "", starts=50, ends=75, priority=60, upload=5),
            Rule(4, "quarantine", 2, "", starts=60, ends=90),
            Rule(5, "destination", None, "Kids", ends=60, destination="198.51.100.1"),
        )
        groups = {1: "Kids", 2: "Kids"}
        self.assertEqual(
            resolve(rules, groups, 49).rates, ((1, 0, 20, 30), (2, 10, 20, 30))
        )
        middle = resolve(rules, groups, 60)
        self.assertEqual(middle.rates, ((1, 5, 20, 60),))
        self.assertEqual(middle.blocked, (2,))
        self.assertEqual(middle.destinations, ())
        self.assertEqual(resolve(rules, groups, 90).blocked, ())
        self.assertEqual(utc_input("1970-01-01T00:01"), 60)
        Rule(
            0,
            "destination",
            1,
            "",
            ends=100,
            destination="198.51.100.1",
            evidence="host.example",
        ).validate()
        with self.assertRaises(ValueError):
            Rule(
                0,
                "destination",
                1,
                "",
                destination="198.51.100.1",
                evidence="*.example",
            ).validate()

    def test_additive_schema_and_one_winner_for_concurrent_edits(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "state.db"
            with sqlite3.connect(file) as db:
                db.executescript(
                    "create table legacy(value integer); insert into legacy values(7);"
                )
            store = OperatorStore(file)
            id_ = store.save(Rule(0, "limit", 1, "", upload=5))
            (prior,) = store.rules()

            def edit(rate):
                try:
                    store.save(
                        replace(prior, upload=rate),
                        replace_id=id_,
                        expected=rule_revision(prior),
                    )
                except ValueError:
                    return False
                return True

            with ThreadPoolExecutor(max_workers=2) as workers:
                self.assertEqual(sorted(workers.map(edit, (6, 7))), [False, True])
            self.assertEqual(len(store.events()), 2)
            store.close()
            store = OperatorStore(file)
            self.assertIn(store.rules()[0].upload, (6, 7))
            self.assertEqual(len(store.events()), 2)
            store.close()
            with sqlite3.connect(file) as db:
                self.assertEqual(
                    db.execute("select value from legacy").fetchone(), (7,)
                )

    def test_web_forms_fail_closed_and_associate_without_merging(self):
        tracker = TrafficTracker(monitor_config())
        self.addCleanup(tracker.close)
        policies, policy_store = policy_manager(None)
        self.addCleanup(policy_store.close)
        store = OperatorStore(":memory:")
        self.addCleanup(store.close)
        tracker.process(packet(100, "10.0.10.11", "198.51.100.8"))
        tracker.process(
            replace(
                packet(101, "10.0.10.12", "198.51.100.8"), src_mac="02:00:00:00:00:12"
            )
        )
        original = [
            (d.device_id, d.current_ip, d.stable_id)
            for d in tracker.identity_store.devices()
        ]
        operator = OperatorRuntime(
            store, tracker.identity_store, policies, LivePacketSource("lan0")
        )
        app = create_app(tracker, policies, csrf_token="token", operator=operator)
        client = app.test_client()
        self.assertEqual(client.get("/operator").status_code, 200)
        self.assertEqual(
            client.post(
                "/operator", data={"action": "group", "name": "Kids"}
            ).status_code,
            400,
        )
        self.assertEqual(
            client.post(
                "/operator", data={"action": "group", "name": "Kids", "_csrf": "token"}
            ).status_code,
            303,
        )
        self.assertIn(b"Kids", client.get("/operator").data)
        payload = {
            "action": "save",
            "_csrf": "token",
            "scope": "d:1",
            "kind": "limit",
            "upload": "5",
        }
        self.assertEqual(client.post("/operator", data=payload).status_code, 303)
        self.assertIn(b"5 / inherit", client.get("/operator").data)
        self.assertFalse(store.get("firewall_enabled", False))
        association = {
            "_csrf": "token",
            "action": "link",
            "related": "2",
            "note": "Confirmed by operator",
        }
        self.assertEqual(
            client.post("/devices/1/association", data=association).status_code, 303
        )
        self.assertIn(b"Associated record 2", client.get("/devices/1").data)
        self.assertEqual(
            original,
            [
                (d.device_id, d.current_ip, d.stable_id)
                for d in tracker.identity_store.devices()
            ],
        )
        association["action"] = "unlink"
        self.assertEqual(
            client.post("/devices/1/association", data=association).status_code, 303
        )
        self.assertEqual(tracker.identity_store.linked_identities(2), ())

    def test_private_macs_and_independent_directions(self):
        with patch("gateway_monitor.fingerprint._vendor") as lookup:
            self.assertIsNone(vendor_for_mac("32:11:22:33:44:55"))
            lookup.assert_not_called()
            vendor_for_mac("0c:b6:d2:00:00:01")
            lookup.assert_called_once_with("0CB6D2")
        plan = ShapingPlan(
            "lan0",
            "dcnifb0",
            8,
            (
                DeviceRate("02:00:00:00:00:11", 6, 0, 100),
                DeviceRate("02:00:00:00:00:12", 6, 5, 0),
            ),
        )
        self.assertEqual(
            [
                (n, rate, ceil, prio)
                for n, _, rate, ceil, prio in plan.classes("upload")
            ],
            [(0, 1, 6, 1), (1, 1, 6, 7)],
        )
        self.assertEqual([n for n, *_ in plan.classes("download")], [1])
