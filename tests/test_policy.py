import json
import subprocess
import unittest
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory

from gateway_monitor.policy import (
    NFT_OWNER_COMMENT,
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
        self,
        *,
        table_exists: bool = False,
        table_owned: bool = True,
        failure_at: int | None = None,
    ) -> None:
        self.table_exists = table_exists
        self.table_owned = table_owned
        self.failure_at = failure_at
        self.calls: list[tuple[list[str], str | None]] = []

    def run(self, arguments, *, input_text=None):  # type: ignore[no-untyped-def]
        self.calls.append((list(arguments), input_text))
        if self.failure_at == len(self.calls):
            return CommandResult(1, stderr="simulated failure")
        if "--json" in arguments:
            tables = []
            if self.table_exists:
                table = {"family": "inet", "name": "dcnmc", "handle": 42}
                if self.table_owned:
                    table["comment"] = NFT_OWNER_COMMENT
                tables.append({"table": table})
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
                ["/usr/sbin/nft", "--json", "--handle", "list", "tables"],
                ["/usr/sbin/nft", "--check", "--file", "-"],
                ["/usr/sbin/nft", "--file", "-"],
            ],
        )
        self.assertIn("delete table inet handle 42", ruleset)
        self.assertIn("create table inet dcnmc", ruleset)
        self.assertIn(f'comment "{NFT_OWNER_COMMENT}"', ruleset)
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

    def test_preserves_unowned_name_collision(self) -> None:
        runner = FakeRunner(table_exists=True, table_owned=False)
        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
        )
        with self.assertRaisesRegex(NftablesError, "without.*ownership marker"):
            controller.reconcile([], [])
        self.assertEqual(
            [call[0] for call in runner.calls],
            [["/usr/sbin/nft", "--json", "--handle", "list", "tables"]],
        )

    def test_atomic_create_preserves_collision_introduced_before_apply(self) -> None:
        class RacingCollisionRunner(FakeRunner):
            def __init__(self) -> None:
                super().__init__()
                self.table: dict[str, object] | None = None

            def run(self, arguments, *, input_text=None):  # type: ignore[no-untyped-def]
                self.calls.append((list(arguments), input_text))
                if "--json" in arguments:
                    return CommandResult(0, stdout='{"nftables": []}')
                if "--check" in arguments:
                    # Another process wins the name after inspection/check.
                    self.table = {
                        "owner": "administrator",
                        "objects": ["keep-this-rule"],
                    }
                    return CommandResult(0)
                assert self.table is not None
                if input_text and "create table inet dcnmc" in input_text:
                    # nft create semantics reject the batch atomically.
                    return CommandResult(1, stderr="File exists")
                # This models the old implicit-add failure mode: following
                # statements would operate on the colliding table.
                self.table["objects"] = ["keep-this-rule", "application-object"]
                return CommandResult(0)

        runner = RacingCollisionRunner()
        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
        )
        expected_collision = {
            "owner": "administrator",
            "objects": ["keep-this-rule"],
        }
        with self.assertRaisesRegex(NftablesError, "application failed.*File exists"):
            controller.reconcile(["10.0.10.11"], [])
        self.assertEqual(runner.table, deepcopy(expected_collision))
        self.assertNotIn("delete table", runner.calls[2][1] or "")
        self.assertIn("create table inet dcnmc", runner.calls[2][1] or "")

    def test_refuses_owned_table_without_valid_handle(self) -> None:
        class MissingHandleRunner(FakeRunner):
            def run(self, arguments, *, input_text=None):  # type: ignore[no-untyped-def]
                return CommandResult(
                    0,
                    stdout=json.dumps(
                        {
                            "nftables": [
                                {
                                    "table": {
                                        "family": "inet",
                                        "name": "dcnmc",
                                        "comment": NFT_OWNER_COMMENT,
                                    }
                                }
                            ]
                        }
                    ),
                )

        controller = NftablesController(
            binary="/usr/sbin/nft", lan_interface="lan0", runner=MissingHandleRunner()
        )
        with self.assertRaisesRegex(NftablesError, "kernel handle"):
            controller.reconcile([], [])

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
                owned_table_handle=None,
                blocked_devices=["10.0.10.11; flush ruleset"],
                blocked_destinations=[],
            )

    def test_rejects_unsafe_interface_even_when_constructed_directly(self) -> None:
        for interface in (
            'lan0"; flush ruleset',
            ".",
            "..",
            "lan:1",
            "lan/1",
            "lan 1",
            "a" * 16,
        ):
            with self.subTest(interface=interface):
                with self.assertRaises(PolicyValidationError):
                    NftablesController(
                        binary="/usr/sbin/nft",
                        lan_interface=interface,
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
        for destination in ("10.0.10.1", "10.0.10.12"):
            with self.subTest(destination=destination):
                with self.assertRaisesRegex(
                    PolicyValidationError, "only support forwarded destinations"
                ):
                    policies.set_destination_blocked("10.0.10.11", destination, True)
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
        snapshot = policies.snapshot()
        self.assertFalse(snapshot.enforcement_synchronized)
        self.assertIsNone(snapshot.applied_blocked_devices)
        self.assertIn("rejected", snapshot.enforcement_error or "")
        store.close()

    def test_runner_oserror_and_timeout_are_policy_apply_failures(self) -> None:
        for failure in (
            OSError("nft disappeared"),
            subprocess.TimeoutExpired(["/usr/sbin/nft"], 10),
        ):
            with self.subTest(failure=type(failure).__name__):

                class RaisingRunner(FakeRunner):
                    def run(  # type: ignore[no-untyped-def]
                        self, arguments, *, input_text=None
                    ):
                        if "--json" in arguments:
                            return super().run(arguments, input_text=input_text)
                        raise failure

                store = PolicyStore(":memory:")
                policies = manager(
                    store,
                    NftablesController(
                        binary="/usr/sbin/nft",
                        lan_interface="lan0",
                        runner=RaisingRunner(),
                    ),
                )
                with self.assertRaises(PolicyApplyError):
                    policies.set_device_blocked("10.0.10.11", True)
                snapshot = policies.snapshot()
                self.assertEqual(snapshot.blocked_devices, ("10.0.10.11",))
                self.assertFalse(snapshot.enforcement_synchronized)
                self.assertIn(type(failure).__name__, snapshot.enforcement_error or "")
                store.close()

    def test_runner_oserror_and_timeout_during_apply_are_policy_failures(self) -> None:
        for failure in (
            OSError("nft disappeared during apply"),
            subprocess.TimeoutExpired(["/usr/sbin/nft", "--file", "-"], 10),
        ):
            with self.subTest(failure=type(failure).__name__):

                class ApplyRaisingRunner(FakeRunner):
                    def run(  # type: ignore[no-untyped-def]
                        self, arguments, *, input_text=None
                    ):
                        if arguments == ["/usr/sbin/nft", "--file", "-"]:
                            self.calls.append((list(arguments), input_text))
                            raise failure
                        return super().run(arguments, input_text=input_text)

                store = PolicyStore(":memory:")
                runner = ApplyRaisingRunner()
                policies = manager(
                    store,
                    NftablesController(
                        binary="/usr/sbin/nft",
                        lan_interface="lan0",
                        runner=runner,
                    ),
                )
                with self.assertRaises(PolicyApplyError):
                    policies.set_device_blocked("10.0.10.11", True)
                self.assertEqual(len(runner.calls), 3)
                snapshot = policies.snapshot()
                self.assertEqual(snapshot.blocked_devices, ("10.0.10.11",))
                self.assertFalse(snapshot.enforcement_synchronized)
                self.assertIn(type(failure).__name__, snapshot.enforcement_error or "")
                store.close()

    def test_failed_change_preserves_last_confirmed_applied_state(self) -> None:
        store = PolicyStore(":memory:")
        runner = FakeRunner()
        policies = manager(
            store,
            NftablesController(
                binary="/usr/sbin/nft", lan_interface="lan0", runner=runner
            ),
        )
        policies.set_device_blocked("10.0.10.11", True)
        runner.failure_at = len(runner.calls) + 2
        with self.assertRaises(PolicyApplyError):
            policies.set_destination_blocked("10.0.10.11", "198.51.100.10", True)
        snapshot = policies.snapshot()
        self.assertEqual(snapshot.blocked_devices, ("10.0.10.11",))
        self.assertEqual(
            snapshot.blocked_destinations,
            (("10.0.10.11", "198.51.100.10"),),
        )
        self.assertEqual(snapshot.applied_blocked_devices, ("10.0.10.11",))
        self.assertEqual(snapshot.applied_blocked_destinations, ())
        self.assertFalse(snapshot.enforcement_synchronized)
        store.close()

    def test_disabled_enforcement_reports_kernel_state_unknown(self) -> None:
        store = PolicyStore(":memory:")
        policies = manager(store, None)
        policies.reconcile()
        snapshot = policies.snapshot()
        self.assertFalse(snapshot.enforcement_available)
        self.assertFalse(snapshot.enforcement_synchronized)
        self.assertIsNone(snapshot.applied_blocked_devices)
        self.assertIn("not inspected or removed", snapshot.enforcement_error or "")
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
