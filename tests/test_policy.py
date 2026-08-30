import json
import unittest
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory

from gateway_monitor.policy import (
    CommandResult,
    EnforcementUnavailable,
    NftablesController,
    NftablesError,
    PolicyApplyError,
    PolicyManager,
    PolicyStore,
    PolicyValidationError,
)


class FakeRunner:
    def __init__(
        self, *, table_exists: bool = False, failure_at: int | None = None
    ) -> None:
        self.table_exists = table_exists
        self.failure_at = failure_at
        self.calls: list[tuple[list[str], str | None]] = []

    def run(self, arguments, *, input_text=None):  # type: ignore[no-untyped-def]
        self.calls.append((list(arguments), input_text))
        if self.failure_at == len(self.calls):
            return CommandResult(1, stderr="simulated failure")
        if "--json" in arguments:
            tables = []
            if self.table_exists:
                tables.append({"table": {"family": "inet", "name": "dcnmc"}})
            return CommandResult(0, stdout=json.dumps({"nftables": tables}))
        return CommandResult(0)


def manager(store: PolicyStore, controller: NftablesController | None) -> PolicyManager:
    return PolicyManager(
        store=store,
        internal_network=IPv4Network("10.0.10.0/24"),
        gateway_ips=frozenset({IPv4Address("10.0.10.1")}),
        controller=controller,
    )


class PolicyStoreTests(unittest.TestCase):
    def test_policy_is_idempotent_and_persists(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            store = PolicyStore(path)
            store.set_device_blocked("10.0.10.11", True)
            store.set_device_blocked("10.0.10.11", True)
            store.set_destination_blocked("10.0.10.11", "198.51.100.10", True)
            store.close()

            reopened = PolicyStore(path)
            self.assertEqual(reopened.blocked_devices(), ("10.0.10.11",))
            self.assertEqual(
                reopened.blocked_destinations(),
                (("10.0.10.11", "198.51.100.10"),),
            )
            reopened.close()


class NftablesControllerTests(unittest.TestCase):
    def test_reconcile_uses_fixed_commands_and_owned_table(self) -> None:
        runner = FakeRunner(table_exists=True)
        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
        )
        ruleset = controller.reconcile(
            ["10.0.10.11"], [("10.0.10.11", "198.51.100.10")]
        )
        self.assertEqual(
            [call[0] for call in runner.calls],
            [
                ["/usr/sbin/nft", "--json", "list", "tables"],
                ["/usr/sbin/nft", "--check", "--file", "-"],
                ["/usr/sbin/nft", "--file", "-"],
            ],
        )
        self.assertIn("delete table inet dcnmc", ruleset)
        self.assertIn('iifname "lan0"', ruleset)
        self.assertIn("10.0.10.11 . 198.51.100.10", ruleset)
        self.assertIn("ip daddr . ip saddr @blocked_device_destinations", ruleset)
        self.assertNotIn("flush ruleset", ruleset)
        self.assertEqual(runner.calls[1][1], runner.calls[2][1])

    def test_stops_if_check_fails(self) -> None:
        runner = FakeRunner(failure_at=2)
        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
        )
        with self.assertRaisesRegex(NftablesError, "rejected"):
            controller.reconcile([], [])
        self.assertEqual(len(runner.calls), 2)

    def test_rejects_invalid_list_json(self) -> None:
        class InvalidRunner(FakeRunner):
            def run(self, arguments, *, input_text=None):  # type: ignore[no-untyped-def]
                return CommandResult(0, stdout="not json")

        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=InvalidRunner()
        )
        with self.assertRaisesRegex(NftablesError, "invalid JSON"):
            controller.reconcile([], [])

    def test_rejects_wrong_list_json_shape(self) -> None:
        class InvalidRunner(FakeRunner):
            def run(self, arguments, *, input_text=None):  # type: ignore[no-untyped-def]
                return CommandResult(0, stdout='{"nftables": {}}')

        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=InvalidRunner()
        )
        with self.assertRaisesRegex(NftablesError, "invalid JSON"):
            controller.reconcile([], [])

    def test_rejects_tampered_persisted_values_before_rendering(self) -> None:
        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=FakeRunner()
        )
        with self.assertRaises(PolicyValidationError):
            controller.render_ruleset(
                table_exists=False,
                blocked_devices=["10.0.10.11; flush ruleset"],
                blocked_destinations=[],
            )

    def test_rejects_unsafe_interface_even_when_constructed_directly(self) -> None:
        with self.assertRaises(PolicyValidationError):
            NftablesController(
                binary="/usr/sbin/nft",
                lan_interface='lan0"; flush ruleset',
                runner=FakeRunner(),
            )


class PolicyManagerTests(unittest.TestCase):
    def test_disabled_enforcement_refuses_without_persisting(self) -> None:
        store = PolicyStore(":memory:")
        policies = manager(store, None)
        with self.assertRaises(EnforcementUnavailable):
            policies.set_device_blocked("10.0.10.11", True)
        self.assertEqual(store.blocked_devices(), ())
        store.close()

    def test_validates_device_and_destination(self) -> None:
        store = PolicyStore(":memory:")
        runner = FakeRunner()
        policies = manager(
            store,
            NftablesController(
                binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
            ),
        )
        with self.assertRaises(PolicyValidationError):
            policies.set_device_blocked("10.0.11.2", True)
        with self.assertRaises(PolicyValidationError):
            policies.set_device_blocked("10.0.10.1", True)
        with self.assertRaises(PolicyValidationError):
            policies.set_destination_blocked("10.0.10.11", "224.0.0.1", True)
        with self.assertRaises(PolicyValidationError):
            policies.set_destination_blocked("10.0.10.11", "10.0.10.255", True)
        store.close()

    def test_mutation_reconciles_complete_desired_state(self) -> None:
        store = PolicyStore(":memory:")
        runner = FakeRunner()
        policies = manager(
            store,
            NftablesController(
                binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
            ),
        )
        policies.set_device_blocked("10.0.10.11", True)
        policies.set_destination_blocked("10.0.10.12", "198.51.100.20", True)
        snapshot = policies.snapshot()
        self.assertEqual(snapshot.blocked_devices, ("10.0.10.11",))
        self.assertEqual(
            snapshot.blocked_destinations,
            (("10.0.10.12", "198.51.100.20"),),
        )
        self.assertTrue(snapshot.enforcement_available)
        store.close()

    def test_failed_apply_leaves_desired_state_for_later_reconciliation(self) -> None:
        store = PolicyStore(":memory:")
        policies = manager(
            store,
            NftablesController(
                binary="/usr/sbin/nft",
                lan_interface="lan0",
                runner=FakeRunner(failure_at=2),
            ),
        )
        with self.assertRaises(PolicyApplyError) as raised:
            policies.set_device_blocked("10.0.10.11", True)
        self.assertTrue(raised.exception.desired_state_persisted)
        self.assertEqual(store.blocked_devices(), ("10.0.10.11",))
        store.close()

    def test_reconcile_revalidates_tampered_persisted_device(self) -> None:
        store = PolicyStore(":memory:")
        store.set_device_blocked("203.0.113.5", True)
        runner = FakeRunner()
        policies = manager(
            store,
            NftablesController(
                binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
            ),
        )
        with self.assertRaises(PolicyValidationError):
            policies.reconcile()
        self.assertEqual(runner.calls, [])
        store.close()


if __name__ == "__main__":
    unittest.main()
