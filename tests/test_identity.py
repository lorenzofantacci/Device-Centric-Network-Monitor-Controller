import sqlite3
import time
import unittest
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory

from gateway_monitor.identity import (
    IdentityCapacityError,
    IdentityStore,
    parse_dnsmasq_leases,
)
from gateway_monitor.packet import NormalizedPacket
from gateway_monitor.policy import NftablesController, PolicyManager, PolicyStore
from gateway_monitor.tracker import TrafficTracker
from gateway_monitor.web import create_app
from tests.test_policy import FakeRunner
from tests.test_tracker import monitor_config

MAC_A = "aa:bb:cc:dd:ee:fe"
MAC_B = "02:11:22:33:44:56"


def identity_store(path: str | Path = ":memory:") -> IdentityStore:
    return IdentityStore(
        path,
        internal_network=IPv4Network("10.0.10.0/24"),
        gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
    )


def lease(expiry: int, mac: str, ip: str, hostname: str = "*") -> str:
    return f"{expiry} {mac} {ip} {hostname} 01:{mac}\n"


def traffic(timestamp: float, ip: str, mac: str, remote: str) -> NormalizedPacket:
    return NormalizedPacket(
        timestamp=timestamp,
        src_ip=ip,
        dst_ip=remote,
        protocol="UDP",
        src_port=50000,
        dst_port=443,
        ip_bytes=100,
        src_mac=mac,
        dst_mac="02:00:00:00:00:01",
        tcp_flags=0,
    )


class DnsmasqLeaseTests(unittest.TestCase):
    def test_parser_handles_missing_hostname_and_malformed_lines(self) -> None:
        text = (
            lease(200, MAC_A, "10.0.10.139")
            + "not-a-lease\n"
            + lease(210, MAC_B, "10.0.10.136", "Fantaccis-iMac")
        )
        parsed, errors = parse_dnsmasq_leases(text)
        self.assertEqual(len(parsed), 2)
        self.assertIsNone(parsed[0].hostname)
        self.assertEqual(parsed[1].hostname, "Fantaccis-iMac")
        self.assertEqual(len(errors), 1)

    def test_zero_expiry_is_an_infinite_dnsmasq_lease(self) -> None:
        parsed, errors = parse_dnsmasq_leases(lease(0, MAC_A, "10.0.10.139", "iphone"))
        self.assertEqual(errors, ())
        self.assertIsNone(parsed[0].expires_at)


class IdentityStoreTests(unittest.TestCase):
    def test_same_mac_changes_ip_without_duplicate_device(self) -> None:
        store = identity_store()
        store.ingest_dnsmasq_text(lease(300, MAC_A, "10.0.10.11"), now=100)
        store.ingest_dnsmasq_text(lease(400, MAC_A, "10.0.10.139"), now=200)
        devices = store.devices(now=200)
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].current_ip, "10.0.10.139")
        self.assertEqual(
            {item.ip for item in devices[0].addresses},
            {"10.0.10.11", "10.0.10.139"},
        )
        self.assertFalse(
            next(
                item for item in devices[0].addresses if item.ip.endswith(".11")
            ).current
        )
        store.close()

    def test_repeated_lease_is_idempotent_and_hostname_can_appear(self) -> None:
        store = identity_store()
        first = lease(300, MAC_A, "10.0.10.139")
        store.ingest_dnsmasq_text(first, now=100)
        store.ingest_dnsmasq_text(first, now=110)
        store.ingest_dnsmasq_text(
            lease(400, MAC_A, "10.0.10.139", "example-device"), now=120
        )
        device = store.devices(now=120)[0]
        self.assertEqual(len(device.addresses), 1)
        self.assertEqual(device.dhcp_hostname, "example-device")
        self.assertEqual(len(device.hostnames), 1)
        store.close()

    def test_same_ip_later_belongs_to_a_different_mac(self) -> None:
        store = identity_store()
        first = store.ingest_dnsmasq_text(lease(150, MAC_A, "10.0.10.139"), now=100)
        self.assertEqual(first.active, 1)
        store.ingest_dnsmasq_text(lease(300, MAC_B, "10.0.10.139"), now=200)
        devices = store.devices(now=200)
        self.assertEqual(len(devices), 2)
        by_mac = {device.mac: device for device in devices}
        self.assertIsNone(by_mac[MAC_A].current_ip)
        self.assertEqual(by_mac[MAC_B].current_ip, "10.0.10.139")
        store.close()

    def test_expired_lease_is_history_not_current_assignment(self) -> None:
        store = identity_store()
        row = lease(150, MAC_A, "10.0.10.139")
        store.ingest_dnsmasq_text(row, now=100)
        result = store.ingest_dnsmasq_text(row, now=151)
        device = store.devices(now=151)[0]
        self.assertEqual(result.expired, 1)
        self.assertIsNone(device.current_ip)
        self.assertEqual(device.addresses[0].ip, "10.0.10.139")
        store.close()

    def test_active_dhcp_lease_outranks_straggling_packet_address(self) -> None:
        store = identity_store()
        store.ingest_dnsmasq_text(lease(300, MAC_A, "10.0.10.139"), now=100)
        store.observe_packet(MAC_A, "10.0.10.11", 200)
        device = store.devices(now=200)[0]
        self.assertEqual(device.current_ip, "10.0.10.139")
        self.assertEqual(
            {address.ip for address in device.addresses},
            {"10.0.10.11", "10.0.10.139"},
        )
        store.observe_packet(MAC_A, "10.0.10.11", 301)
        self.assertEqual(store.devices(now=301)[0].current_ip, "10.0.10.11")
        store.close()

    def test_malformed_and_out_of_scope_rows_are_safe_and_logged(self) -> None:
        store = identity_store()
        text = "bad row\n" + lease(300, MAC_A, "192.0.2.10")
        with self.assertLogs("dcnmc.identity", level="WARNING") as logs:
            result = store.ingest_dnsmasq_text(text, now=100)
        self.assertEqual(result.malformed, 1)
        self.assertEqual(store.devices(now=100), ())
        self.assertIn("malformed", " ".join(logs.output))
        self.assertIn("out-of-scope", " ".join(logs.output))
        store.close()

    def test_bulk_device_read_matches_individual_records(self) -> None:
        store = identity_store()
        store.ingest_dnsmasq_text(lease(300, MAC_A, "10.0.10.11", "laptop"), now=100)
        store.ingest_dnsmasq_text(lease(300, MAC_B, "10.0.10.12", "phone"), now=110)
        store.observe_packet(MAC_A, "10.0.10.13", 120)
        store.observe_ipv6_packet(MAC_A, "2001:db8::10", 130)
        bulk = store.devices(now=140)
        individual = tuple(store.device(device.device_id, now=140) for device in bulk)
        self.assertEqual(bulk, individual)
        self.assertEqual(len(bulk), 2)
        store.close()

    def test_bulk_device_read_uses_one_query_per_table(self) -> None:
        store = identity_store()
        for index in range(8):
            store.observe_packet(
                f"02:00:00:00:00:{index + 1:02x}", f"10.0.10.{10 + index}", 100
            )
        statements: list[str] = []
        store._connection.set_trace_callback(statements.append)
        try:
            devices = store.devices(now=200)
        finally:
            store._connection.set_trace_callback(None)
        self.assertEqual(len(devices), 8)
        # One lease-expiry probe, one packet-current probe, and four snapshot
        # tables. The previous per-device path issued roughly five statements
        # per device.
        self.assertLessEqual(len(statements), 7)
        store.close()

    def test_unknown_mac_packet_cannot_steal_active_dhcp_current_address(self) -> None:
        store = identity_store()
        store.ingest_dnsmasq_text(lease(300, MAC_A, "10.0.10.11", "laptop"), now=100)
        victim_id = store.device_for_ip("10.0.10.11").device_id

        stolen = store.observe_packet(MAC_B, "10.0.10.11", 120)

        # The spoofed frame is retained as non-current address evidence, but
        # an active DHCP lease keeps the authoritative current claim.
        self.assertNotEqual(stolen.identity.device_id, victim_id)
        self.assertIsNone(stolen.identity.current_ip)
        self.assertFalse(stolen.current_address_changed)
        self.assertEqual(store.device(victim_id, now=120).current_ip, "10.0.10.11")
        evidence = [
            (address.ip, address.current) for address in stolen.identity.addresses
        ]
        self.assertIn(("10.0.10.11", False), evidence)
        # The legitimate device's own traffic must not flip-flop either.
        restored = store.observe_packet(MAC_A, "10.0.10.11", 130)
        self.assertFalse(restored.current_address_changed)
        self.assertEqual(store.device(victim_id, now=130).current_ip, "10.0.10.11")
        store.close()

    def test_expired_dhcp_lease_permits_cross_mac_takeover(self) -> None:
        store = identity_store()
        store.ingest_dnsmasq_text(lease(300, MAC_A, "10.0.10.11"), now=100)
        victim_id = store.device_for_ip("10.0.10.11").device_id

        takeover = store.observe_packet(MAC_B, "10.0.10.11", 500)

        # The victim's lease expired at t=400, so the address is legitimately
        # reusable and the observing MAC may become current.
        self.assertEqual(takeover.identity.current_ip, "10.0.10.11")
        self.assertEqual(store.device(victim_id, now=500).current_ip, None)
        store.close()

    def test_previous_owner_packet_cannot_reclaim_reassigned_dhcp_address(self) -> None:
        store = identity_store()
        store.observe_packet(MAC_A, "10.0.10.11", 100)
        self.assertEqual(store.device_for_ip("10.0.10.11").current_ip, "10.0.10.11")

        # The DHCP server authoritatively reassigned the address to a new MAC.
        store.ingest_dnsmasq_text(lease(300, MAC_B, "10.0.10.11"), now=120)
        reassigned = store.device_for_ip("10.0.10.11")
        self.assertIsNotNone(reassigned)
        self.assertEqual(reassigned.mac, MAC_B)

        # The previous owner's repeated frames must not steal the binding
        # back: they remain non-current address evidence and must not churn
        # the current-address state.
        result = store.observe_packet(MAC_A, "10.0.10.11", 130)
        self.assertIsNone(result.identity.current_ip)
        self.assertFalse(result.current_address_changed)
        self.assertEqual(
            store.device(reassigned.device_id, now=130).current_ip, "10.0.10.11"
        )
        store.close()

    def test_packet_sourced_current_expires_after_inactivity(self) -> None:
        store = IdentityStore(
            ":memory:",
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            packet_current_address_seconds=60,
        )
        self.addCleanup(store.close)
        store.observe_packet(MAC_A, "10.0.10.11", 100)
        self.assertEqual(store.device(1, now=120).current_ip, "10.0.10.11")

        store.expire_leases(160)

        # The current claim is released, but the observation remains as
        # non-current temporal address evidence.
        identity = store.device(1, now=165)
        self.assertIsNone(identity.current_ip)
        self.assertIn(
            ("10.0.10.11", False),
            [(address.ip, address.current) for address in identity.addresses],
        )

        # A returning device immediately re-claims its address.
        result = store.observe_packet(MAC_A, "10.0.10.11", 200)
        self.assertEqual(result.identity.current_ip, "10.0.10.11")

    def test_packet_current_expiry_spares_policy_anchored_device(self) -> None:
        store = IdentityStore(
            ":memory:",
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            packet_current_address_seconds=60,
            protected_device_ids=lambda: frozenset({1}),
        )
        self.addCleanup(store.close)
        store.observe_packet(MAC_A, "10.0.10.11", 100)
        store.expire_leases(500)
        # A blocked device's last known address must not lapse out of the
        # kernel ruleset just because the device went silent.
        self.assertEqual(store.device(1, now=500).current_ip, "10.0.10.11")

    def test_packet_current_expiry_ignores_dhcp_rows(self) -> None:
        store = IdentityStore(
            ":memory:",
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            packet_current_address_seconds=60,
        )
        self.addCleanup(store.close)
        store.ingest_dnsmasq_text(lease(0, MAC_A, "10.0.10.11"), now=100)
        store.expire_leases(5000)
        # DHCP-leased addresses follow their lease, never the packet horizon.
        self.assertEqual(store.device(1, now=5000).current_ip, "10.0.10.11")

    def test_device_capacity_prunes_stale_unprotected_devices(self) -> None:
        store = IdentityStore(
            ":memory:",
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            device_capacity=3,
            packet_current_address_seconds=50,
        )
        self.addCleanup(store.close)
        for index, seen_at in enumerate((100, 110, 120)):
            store.observe_packet(
                f"02:00:00:00:00:{index + 1:02x}", f"10.0.10.{10 + index}", seen_at
            )
        self.assertEqual(store._device_count(), 3)

        # Every device's packet-sourced current went stale past the horizon,
        # so the fourth MAC prunes the oldest stale device instead of
        # exceeding the capacity.
        fourth = store.observe_packet("02:00:00:00:00:04", "10.0.10.20", 200)
        self.assertEqual(fourth.identity.device_id, 4)
        self.assertEqual(store._device_count(), 3)
        self.assertEqual(store.pruned_devices_total, 1)
        with self.assertRaises(KeyError):
            store.device(1, now=200)
        self.assertIsNotNone(store.device(2, now=200))

    def test_device_capacity_spares_leased_and_policy_devices(self) -> None:
        protected: set[int] = set()
        store = IdentityStore(
            ":memory:",
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            device_capacity=2,
            packet_current_address_seconds=0,
            protected_device_ids=lambda: frozenset(protected),
        )
        self.addCleanup(store.close)
        store.ingest_dnsmasq_text(lease(300, MAC_A, "10.0.10.11"), now=100)
        store.observe_packet(MAC_B, "10.0.10.12", 100)

        # Both devices hold live claims (an active lease and a packet-sourced
        # current with the horizon disabled), so nothing may be pruned and
        # the third MAC is refused rather than evicting an anchor.
        with self.assertRaises(IdentityCapacityError):
            store.observe_packet("02:00:00:00:00:03", "10.0.10.13", 150)
        self.assertEqual(store.capacity_rejections, 1)
        self.assertEqual(store._device_count(), 2)

        # After the lease expires, the departed device becomes prunable and
        # the fourth MAC is accepted in its place.
        fourth = store.observe_packet("02:00:00:00:00:03", "10.0.10.13", 700)
        self.assertEqual(fourth.identity.device_id, 3)
        self.assertEqual(store.pruned_devices_total, 1)
        with self.assertRaises(KeyError):
            store.device(1, now=700)

    def test_device_capacity_covers_ipv6_observations(self) -> None:
        store = IdentityStore(
            ":memory:",
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            device_capacity=1,
            packet_current_address_seconds=0,
        )
        self.addCleanup(store.close)
        store.observe_ipv6_packet("02:00:00:00:00:01", "fd00::10", 100)
        with self.assertRaises(IdentityCapacityError):
            store.observe_ipv6_packet("02:00:00:00:00:02", "fd00::11", 110)

    def test_identity_bounds_fail_safe_when_provider_fails(self) -> None:
        def broken() -> frozenset[int]:
            raise RuntimeError("provider unavailable")

        store = IdentityStore(
            ":memory:",
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            device_capacity=1,
            packet_current_address_seconds=60,
            protected_device_ids=broken,
        )
        self.addCleanup(store.close)
        store.observe_packet(MAC_A, "10.0.10.11", 100)
        # With the protection provider unavailable, pruning and packet
        # expiry are suspended: enforcement anchors cannot be lost to a
        # bug, so creation is refused instead.
        with self.assertRaises(IdentityCapacityError):
            store.observe_packet(MAC_B, "10.0.10.12", 200)
        store.expire_leases(500)
        self.assertEqual(store.device(1, now=500).current_ip, "10.0.10.11")

    def test_additive_schema_preserves_existing_v1_policy_and_restart(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            connection = sqlite3.connect(path)
            connection.execute(
                """
                CREATE TABLE blocked_devices(
                    device_ip TEXT PRIMARY KEY, created_at REAL NOT NULL
                )
                """
            )
            connection.execute("INSERT INTO blocked_devices VALUES ('10.0.10.11', 1)")
            connection.commit()
            connection.close()

            store = identity_store(path)
            store.ingest_dnsmasq_text(
                lease(2_000_000_000, MAC_A, "10.0.10.139", "iphone"),
                now=1_900_000_000,
            )
            stable_id = store.devices(now=1_900_000_000)[0].stable_id
            store.close()

            reopened = identity_store(path)
            device = reopened.devices(now=1_900_000_001)[0]
            self.assertEqual(device.stable_id, stable_id)
            self.assertEqual(device.current_ip, "10.0.10.139")
            policy = PolicyStore(path)
            self.assertEqual(policy.blocked_devices(), ("10.0.10.11",))
            policy.close()
            reopened.close()


class IdentityTrackerTests(unittest.TestCase):
    def test_invalid_packet_mac_does_not_crash_attribution(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(
            traffic(100, "10.0.10.11", "ff:ff:ff:ff:ff:ff", "198.51.100.10")
        )
        device = tracker.device_snapshot("10.0.10.11", now=100)
        self.assertIsNotNone(device)
        assert device is not None
        self.assertIsNone(device.mac)
        self.assertEqual(device.upload_bytes, 100)

    def test_traffic_across_two_ips_stays_on_one_logical_device(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(traffic(100, "10.0.10.11", MAC_A, "198.51.100.10"))
        tracker.process(traffic(200, "10.0.10.139", MAC_A, "198.51.100.20"))
        network = tracker.network_snapshot(now=200)
        self.assertEqual(len(network.devices), 1)
        device = network.devices[0]
        self.assertEqual(device.current_ip, "10.0.10.139")
        self.assertEqual(device.previous_ips, ("10.0.10.11",))
        self.assertEqual(device.upload_bytes, 200)
        self.assertEqual(
            {flow.device_ip for flow in device.active_flows},
            {"10.0.10.11", "10.0.10.139"},
        )

    def test_ip_reuse_updates_both_logical_device_current_states(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(traffic(100, "10.0.10.139", MAC_A, "198.51.100.10"))
        tracker.process(traffic(200, "10.0.10.139", MAC_B, "198.51.100.20"))
        devices = tracker.network_snapshot(now=200).devices
        self.assertEqual(len(devices), 2)
        by_mac = {device.mac: device for device in devices}
        self.assertIsNone(by_mac[MAC_A].current_ip)
        self.assertEqual(by_mac[MAC_B].current_ip, "10.0.10.139")

    def test_homepage_renders_address_change_as_one_device_row(self) -> None:
        tracker = TrafficTracker(monitor_config())
        tracker.process(traffic(100, "10.0.10.11", MAC_A, "198.51.100.10"))
        tracker.process(traffic(200, "10.0.10.139", MAC_A, "198.51.100.20"))
        policy_store = PolicyStore(":memory:")
        policies = PolicyManager(
            store=policy_store,
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            controller=None,
            identity_store=tracker.identity_store,
        )
        app = create_app(tracker, policies, now_provider=lambda: 200)
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data.count(b'href="/devices/'), 1)
        self.assertIn(b"Current IP: 10.0.10.139", response.data)
        self.assertIn(b"Previous: 10.0.10.11", response.data)
        policy_store.close()


class LogicalPolicyTests(unittest.TestCase):
    def test_logical_unblock_can_remove_current_legacy_v1_policy(self) -> None:
        identities = identity_store()
        now = time.time()
        identities.ingest_dnsmasq_text(
            lease(int(now + 3600), MAC_A, "10.0.10.11"), now=now
        )
        device_id = identities.devices(now=now)[0].device_id
        policy_store = PolicyStore(":memory:")
        policy_store.set_device_blocked("10.0.10.11", True)
        policy_store.set_destination_blocked("10.0.10.11", "198.51.100.10", True)
        policies = PolicyManager(
            store=policy_store,
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            controller=NftablesController(
                binary="/usr/sbin/nft", lan_interface="lan0", runner=FakeRunner()
            ),
            identity_store=identities,
        )
        policies.reconcile()
        policies.set_logical_device_blocked(
            device_id, False, remove_legacy_ip="10.0.10.11"
        )
        policies.set_logical_destination_blocked(
            device_id,
            "198.51.100.10",
            False,
            remove_legacy_ip="10.0.10.11",
        )
        self.assertEqual(policy_store.blocked_devices(), ())
        self.assertEqual(policy_store.blocked_destinations(), ())
        self.assertEqual(policies.snapshot().applied_blocked_devices, ())
        self.assertEqual(policies.snapshot().applied_blocked_destinations, ())
        policy_store.close()
        identities.close()

    def test_spoofed_cross_mac_packet_cannot_void_logical_block(self) -> None:
        identities = identity_store()
        now = time.time()
        identities.ingest_dnsmasq_text(
            lease(int(now + 3600), MAC_A, "10.0.10.11"), now=now
        )
        device_id = identities.devices(now=now)[0].device_id
        policy_store = PolicyStore(":memory:")
        policies = PolicyManager(
            store=policy_store,
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            controller=NftablesController(
                binary="/usr/sbin/nft", lan_interface="lan0", runner=FakeRunner()
            ),
            identity_store=identities,
        )
        policies.set_logical_device_blocked(device_id, True)
        self.assertEqual(policies.snapshot().applied_blocked_devices, ("10.0.10.11",))

        # One frame from an unknown MAC claiming the victim's leased address
        # must not remove the victim's applied kernel drop rule.
        stolen = identities.observe_packet(MAC_B, "10.0.10.11", now + 5)
        self.assertIsNone(stolen.identity.current_ip)
        policies.reconcile_identity_change()
        snapshot = policies.snapshot()
        self.assertEqual(snapshot.blocked_logical_devices, (device_id,))
        self.assertEqual(snapshot.applied_blocked_devices, ("10.0.10.11",))
        policy_store.close()
        identities.close()

    def test_device_block_follows_dhcp_address_change(self) -> None:
        identities = identity_store()
        now = time.time()
        first = identities.ingest_dnsmasq_text(
            lease(int(now + 3600), MAC_A, "10.0.10.11"), now=now
        )
        self.assertEqual(first.active, 1)
        device_id = identities.devices(now=now)[0].device_id
        policy_store = PolicyStore(":memory:")
        runner = FakeRunner()
        policies = PolicyManager(
            store=policy_store,
            internal_network=IPv4Network("10.0.10.0/24"),
            gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
            controller=NftablesController(
                binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
            ),
            identity_store=identities,
        )
        policies.set_logical_device_blocked(device_id, True)
        policies.set_logical_destination_blocked(device_id, "198.51.100.10", True)
        self.assertEqual(policies.snapshot().applied_blocked_devices, ("10.0.10.11",))
        self.assertEqual(
            policies.snapshot().applied_blocked_destinations,
            (("10.0.10.11", "198.51.100.10"),),
        )

        identities.ingest_dnsmasq_text(
            lease(int(now + 7200), MAC_A, "10.0.10.139"), now=now + 10
        )
        policies.reconcile_identity_change()
        snapshot = policies.snapshot()
        self.assertEqual(snapshot.blocked_logical_devices, (device_id,))
        self.assertEqual(snapshot.applied_blocked_devices, ("10.0.10.139",))
        self.assertEqual(
            snapshot.applied_blocked_destinations,
            (("10.0.10.139", "198.51.100.10"),),
        )
        final_ruleset = runner.calls[-1][1] or ""
        self.assertIn("10.0.10.139", final_ruleset)
        self.assertNotIn("10.0.10.11", final_ruleset)
        policy_store.close()
        identities.close()


if __name__ == "__main__":
    unittest.main()
