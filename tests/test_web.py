import time
import unittest
from ipaddress import IPv4Address, IPv4Network

from gateway_monitor.packet import NormalizedPacket
from gateway_monitor.policy import NftablesError, PolicyManager, PolicyStore
from gateway_monitor.tracker import TrafficTracker
from gateway_monitor.web import create_app
from tests.test_tracker import monitor_config


class RecordingController:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[str, ...], tuple[tuple[str, str], ...]]] = []
        self.failure: str | None = None

    def reconcile(self, devices, destinations):  # type: ignore[no-untyped-def]
        if self.failure is not None:
            raise NftablesError(self.failure)
        self.calls.append((tuple(devices), tuple(destinations)))
        return "test ruleset"


def populated_tracker() -> TrafficTracker:
    tracker = TrafficTracker(monitor_config())
    now = time.time()
    tracker.process(
        NormalizedPacket(
            timestamp=now,
            src_ip="10.0.10.11",
            dst_ip="198.51.100.10",
            protocol="TCP",
            src_port=50000,
            dst_port=443,
            ip_bytes=40,
            src_mac="02:00:00:00:00:11",
            dst_mac="02:00:00:00:00:01",
            tcp_flags=0x02,
        )
    )
    return tracker


def policy_manager(controller) -> tuple[PolicyManager, PolicyStore]:  # type: ignore[no-untyped-def]
    store = PolicyStore(":memory:")
    policies = PolicyManager(
        store=store,
        internal_network=IPv4Network("10.0.10.0/24"),
        gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
        controller=controller,
    )
    policies.reconcile()
    return policies, store


class WebTests(unittest.TestCase):
    def test_network_device_flow_and_health_views(self) -> None:
        policies, store = policy_manager(RecordingController())
        app = create_app(
            populated_tracker(),
            policies,
            status_provider=lambda: {"fatal_error": None, "packets_seen": 1},
            csrf_token="test-token",
        )
        app.config["TESTING"] = True
        client = app.test_client()
        index = client.get("/")
        self.assertEqual(index.status_code, 200)
        self.assertIn(b"10.0.10.11", index.data)
        device = client.get("/devices/10.0.10.11")
        self.assertIn(b"198.51.100.10:443", device.data)
        flow = client.get("/devices/10.0.10.11/flows/1")
        self.assertIn(b"TCP flow #1", flow.data)
        health = client.get("/healthz")
        self.assertEqual(health.status_code, 200)
        self.assertTrue(health.get_json()["ok"])
        store.close()

    def test_policy_post_requires_csrf_and_reconciles(self) -> None:
        controller = RecordingController()
        policies, store = policy_manager(controller)
        app = create_app(populated_tracker(), policies, csrf_token="test-token")
        app.config["TESTING"] = True
        client = app.test_client()
        rejected = client.post(
            "/devices/10.0.10.11/restriction", data={"action": "block"}
        )
        self.assertEqual(rejected.status_code, 400)
        accepted = client.post(
            "/devices/10.0.10.11/restriction",
            data={"action": "block", "_csrf": "test-token"},
            follow_redirects=True,
        )
        self.assertEqual(accepted.status_code, 200)
        self.assertIn(b"all forwarded traffic blocked", accepted.data)
        self.assertEqual(policies.snapshot().blocked_devices, ("10.0.10.11",))
        self.assertEqual(controller.calls[-1][0], ("10.0.10.11",))
        store.close()

    def test_disabled_enforcement_is_explicit(self) -> None:
        policies, store = policy_manager(None)
        app = create_app(populated_tracker(), policies, csrf_token="test-token")
        app.config["TESTING"] = True
        response = app.test_client().get("/devices/10.0.10.11")
        self.assertIn(b"Enforcement is disabled", response.data)
        self.assertIn(b"not inspected or removed", response.data)
        store.close()

    def test_failed_apply_is_persistently_unconfirmed_and_unhealthy(self) -> None:
        controller = RecordingController()
        policies, store = policy_manager(controller)
        controller.failure = "simulated nft failure"
        app = create_app(
            populated_tracker(),
            policies,
            status_provider=lambda: {"fatal_error": None},
            csrf_token="test-token",
        )
        app.config["TESTING"] = True
        client = app.test_client()
        response = client.post(
            "/devices/10.0.10.11/restriction",
            data={"action": "block", "_csrf": "test-token"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"not confirmed in nftables", response.data)
        self.assertNotIn(b"all forwarded traffic blocked", response.data)
        policy = policies.snapshot()
        self.assertEqual(policy.blocked_devices, ("10.0.10.11",))
        self.assertEqual(policy.applied_blocked_devices, ())
        self.assertFalse(policy.enforcement_synchronized)
        health = client.get("/healthz")
        self.assertEqual(health.status_code, 503)
        self.assertFalse(health.get_json()["enforcement_synchronized"])
        self.assertIn("simulated nft failure", health.get_json()["enforcement_error"])
        store.close()

    def test_replay_clock_preserves_rates_and_dns_context(self) -> None:
        tracker = populated_tracker()
        last_seen = tracker.last_packet_timestamp
        assert last_seen is not None
        policies, store = policy_manager(None)
        app = create_app(
            tracker,
            policies,
            now_provider=lambda: last_seen,
            csrf_token="test-token",
        )
        app.config["TESTING"] = True
        response = app.test_client().get("/")
        self.assertIn(b"8 B/s", response.data)
        store.close()

    def test_health_reports_capture_failure(self) -> None:
        policies, store = policy_manager(None)
        app = create_app(
            populated_tracker(),
            policies,
            status_provider=lambda: {"fatal_error": "permission denied"},
        )
        response = app.test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.get_json()["ok"])
        store.close()

    def test_health_reports_configured_dhcp_read_failure(self) -> None:
        policies, store = policy_manager(None)
        app = create_app(
            populated_tracker(),
            policies,
            status_provider=lambda: {
                "fatal_error": None,
                "dhcp_enabled": True,
                "dhcp_error": "PermissionError: lease file unreadable",
            },
        )
        response = app.test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.get_json()["ok"])
        self.assertIn("unreadable", response.get_json()["dhcp_error"])
        store.close()


if __name__ == "__main__":
    unittest.main()
