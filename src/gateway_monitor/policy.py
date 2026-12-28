"""Persisted restriction policy and application-owned nftables reconciliation."""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from pathlib import Path
from threading import RLock
from typing import Protocol

from .identity import IdentityStore, normalize_mac
from .ipv6_policy import TABLE as IPV6_EGRESS_TABLE
from .ipv6_policy import IPv6Rules, valid_mark

NFT_FAMILY = "inet"
NFT_TABLE = "dcnmc"
NFT_OWNER_COMMENT = "managed-by-dcnmc-v1"
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


class PolicyError(RuntimeError):
    """Base class for safe policy failures."""


class PolicyValidationError(PolicyError):
    """Raised when a device or destination is outside the support contract."""


class EnforcementUnavailable(PolicyError):
    """Raised when policy mutation is attempted without nftables enabled."""


class NftablesError(PolicyError):
    """Raised when nftables inspection, validation, or application fails."""


class PolicyApplyError(PolicyError):
    """Desired policy was persisted but could not be reconciled to nftables."""

    def __init__(self, message: str, *, desired_state_persisted: bool = True) -> None:
        super().__init__(message)
        self.desired_state_persisted = desired_state_persisted


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class CommandRunner(Protocol):
    def run(
        self, arguments: Sequence[str], *, input_text: str | None = None
    ) -> CommandResult:
        """Run one fixed argument vector without a shell."""


class SubprocessCommandRunner:
    def run(
        self, arguments: Sequence[str], *, input_text: str | None = None
    ) -> CommandResult:
        completed = subprocess.run(
            list(arguments),
            input=input_text,
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
            shell=False,
        )
        return CommandResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    blocked_devices: tuple[str, ...]
    blocked_destinations: tuple[tuple[str, str], ...]
    blocked_logical_devices: tuple[int, ...]
    blocked_logical_destinations: tuple[tuple[int, str], ...]
    applied_blocked_devices: tuple[str, ...] | None
    applied_blocked_destinations: tuple[tuple[str, str], ...] | None
    enforcement_available: bool
    enforcement_synchronized: bool
    enforcement_error: str | None
    ipv6_mac_block: bool = False
    ipv6_blocked_macs: tuple[str, ...] = ()
    ipv6_inbound: bool = False
    ipv6_destination_pairs: tuple[tuple[str, str], ...] = ()
    managed_blocks: tuple[int, ...] = ()
    managed_destinations: tuple[tuple[int, str], ...] = ()


class PolicyStore:
    """SQLite desired-state store; observed traffic is intentionally not persisted."""

    def __init__(self, database_path: str | Path) -> None:
        self.path = Path(database_path)
        if str(database_path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            str(database_path), check_same_thread=False, isolation_level=None
        )
        with self._connection:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_devices (
                    device_ip TEXT PRIMARY KEY,
                    created_at REAL NOT NULL
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_logical_devices (
                    device_id INTEGER PRIMARY KEY,
                    created_at REAL NOT NULL
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_logical_destinations (
                    device_id INTEGER NOT NULL,
                    destination_ip TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (device_id, destination_ip)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_destinations (
                    device_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (device_ip, destination_ip)
                )
                """
            )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def blocked_devices(self) -> tuple[str, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT device_ip FROM blocked_devices ORDER BY device_ip"
            ).fetchall()
        return tuple(str(row[0]) for row in rows)

    def blocked_destinations(self) -> tuple[tuple[str, str], ...]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT device_ip, destination_ip
                FROM blocked_destinations
                ORDER BY device_ip, destination_ip
                """
            ).fetchall()
        return tuple((str(row[0]), str(row[1])) for row in rows)

    def set_device_blocked(self, device_ip: str, blocked: bool) -> None:
        with self._lock, self._connection:
            if blocked:
                self._connection.execute(
                    """
                    INSERT INTO blocked_devices(device_ip, created_at)
                    VALUES (?, ?)
                    ON CONFLICT(device_ip) DO NOTHING
                    """,
                    (device_ip, time.time()),
                )
            else:
                self._connection.execute(
                    "DELETE FROM blocked_devices WHERE device_ip = ?", (device_ip,)
                )

    def set_destination_blocked(
        self, device_ip: str, destination_ip: str, blocked: bool
    ) -> None:
        with self._lock, self._connection:
            if blocked:
                self._connection.execute(
                    """
                    INSERT INTO blocked_destinations(
                        device_ip, destination_ip, created_at
                    ) VALUES (?, ?, ?)
                    ON CONFLICT(device_ip, destination_ip) DO NOTHING
                    """,
                    (device_ip, destination_ip, time.time()),
                )
            else:
                self._connection.execute(
                    """
                    DELETE FROM blocked_destinations
                    WHERE device_ip = ? AND destination_ip = ?
                    """,
                    (device_ip, destination_ip),
                )

    def blocked_logical_devices(self) -> tuple[int, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT device_id FROM blocked_logical_devices ORDER BY device_id"
            ).fetchall()
        return tuple(int(row[0]) for row in rows)

    def blocked_logical_destinations(self) -> tuple[tuple[int, str], ...]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT device_id, destination_ip
                FROM blocked_logical_destinations
                ORDER BY device_id, destination_ip
                """
            ).fetchall()
        return tuple((int(row[0]), str(row[1])) for row in rows)

    def set_logical_device_blocked(
        self,
        device_id: int,
        blocked: bool,
        *,
        remove_legacy_ip: str | None = None,
    ) -> None:
        with self._lock, self._connection:
            if blocked:
                self._require_persistable_identity(device_id)
                self._connection.execute(
                    """
                    INSERT INTO blocked_logical_devices(device_id, created_at)
                    VALUES (?, ?) ON CONFLICT(device_id) DO NOTHING
                    """,
                    (device_id, time.time()),
                )
            else:
                self._connection.execute(
                    "DELETE FROM blocked_logical_devices WHERE device_id = ?",
                    (device_id,),
                )

    def set_logical_destination_blocked(
        self, device_id: int, destination_ip: str, blocked: bool
    ) -> None:
        with self._lock, self._connection:
            if blocked:
                self._require_persistable_identity(device_id)
                self._connection.execute(
                    """
                    INSERT INTO blocked_logical_destinations(
                        device_id, destination_ip, created_at
                    ) VALUES (?, ?, ?)
                    ON CONFLICT(device_id, destination_ip) DO NOTHING
                    """,
                    (device_id, destination_ip, time.time()),
                )
            else:
                self._connection.execute(
                    """
                    DELETE FROM blocked_logical_destinations
                    WHERE device_id = ? AND destination_ip = ?
                    """,
                    (device_id, destination_ip),
                )

    def _require_persistable_identity(self, device_id: int) -> None:
        # Serialize against identity eviction on deployments sharing this DB.
        self._connection.execute("BEGIN IMMEDIATE")
        if (
            self._connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='devices'"
            ).fetchone()
            and self._connection.execute(
                "SELECT 1 FROM devices WHERE device_id=?", (device_id,)
            ).fetchone()
            is None
        ):
            raise PolicyValidationError("logical device does not exist")


class NftablesController:
    """Atomically replaces only the application-owned ``inet dcnmc`` table."""

    def __init__(
        self,
        *,
        binary: str | Path,
        lan_interface: str,
        runner: CommandRunner | None = None,
        ipv6_forward_mark: int | None = None,
    ) -> None:
        self.binary = str(binary)
        if not _valid_interface_name(lan_interface):
            raise PolicyValidationError("invalid LAN interface name for nftables")
        self.lan_interface = lan_interface
        self.runner = runner or SubprocessCommandRunner()
        if ipv6_forward_mark is not None and not valid_mark(ipv6_forward_mark):
            raise PolicyValidationError("invalid reserved IPv6 forwarding mark")
        self.ipv6_forward_mark = ipv6_forward_mark

    def reconcile(
        self,
        blocked_devices: Sequence[str],
        blocked_destinations: Sequence[tuple[str, str]],
        *,
        ipv6_macs: Sequence[str] = (),
        ipv6_pairs: Sequence[tuple[str, str]] = (),
    ) -> str:
        owned_table_handle, ipv6_handle = self._owned_table_handles()
        ruleset = self.render_ruleset(
            owned_table_handle=owned_table_handle,
            blocked_devices=blocked_devices,
            blocked_destinations=blocked_destinations,
            ipv6_macs=ipv6_macs,
            ipv6_pairs=ipv6_pairs,
            ipv6_handle=ipv6_handle,
        )
        check = self._run_command(
            [self.binary, "--check", "--file", "-"],
            input_text=ruleset,
            operation="nftables policy validation failed",
        )
        if check.returncode != 0:
            raise NftablesError(
                f"nftables rejected generated policy: {check.stderr.strip()}"
            )
        apply = self._run_command(
            [self.binary, "--file", "-"],
            input_text=ruleset,
            operation="nftables policy application failed",
        )
        if apply.returncode != 0:
            raise NftablesError(
                f"nftables policy application failed: {apply.stderr.strip()}"
            )
        return ruleset

    def inspect(
        self,
        devices: Sequence[str],
        destinations: Sequence[tuple[str, str]],
        *,
        ipv6_macs: Sequence[str] = (),
        ipv6_pairs: Sequence[tuple[str, str]] = (),
    ) -> dict:
        """Read the live table; counters are scoped to its current generation."""
        result = self._run_command(
            [self.binary, "--json", "--handle", "list", "table", NFT_FAMILY, NFT_TABLE],
            operation="cannot inspect applied policy",
        )
        if result.returncode:
            raise NftablesError("Could not read the managed table from nftables")
        ipv6 = self._ipv6_rules(ipv6_macs, ipv6_pairs)
        try:
            entries = json.loads(result.stdout)["nftables"]
            tables = [row["table"] for row in entries if "table" in row]
            chains = [row["chain"] for row in entries if "chain" in row]
            sets = {row["set"]["name"]: row["set"] for row in entries if "set" in row}
            rules = [row["rule"] for row in entries if "rule" in row]
            owner = len(tables) == 1 and tables[0].get("comment") == NFT_OWNER_COMMENT
            if not owner:
                raise NftablesError("Managed table ownership could not be verified")
            device_set = sets["blocked_devices"]
            pair_set = sets["blocked_device_destinations"]
            actual = tuple(sorted(device_set.get("elem", [])))
            pairs = tuple(
                sorted(tuple(item["concat"]) for item in pair_set.get("elem", []))
            )
            structure = (
                len(chains) == 1
                and all(
                    chains[0].get(key) == value
                    for key, value in {
                        "name": "forward",
                        "type": "filter",
                        "hook": "forward",
                        "prio": -10,
                        "policy": "accept",
                    }.items()
                )
                and len(rules) >= 4
                and len(sets) == 2 + len(tuple(ipv6.sets()))
            )
            structure &= device_set.get("type") == "ipv4_addr" and pair_set.get(
                "type"
            ) == ["ipv4_addr", "ipv4_addr"]
            counters = {}
            for rule, (interface, fields, set_name) in zip(
                rules,
                (
                    ("iifname", ("saddr",), "blocked_devices"),
                    ("oifname", ("daddr",), "blocked_devices"),
                    ("iifname", ("saddr", "daddr"), "blocked_device_destinations"),
                    ("oifname", ("daddr", "saddr"), "blocked_device_destinations"),
                ),
                strict=False,
            ):
                payload = [{"payload": {"protocol": "ip", "field": f}} for f in fields]
                expr = rule["expr"]
                structure &= (
                    rule["chain"] == "forward"
                    and len(expr) == 4
                    and expr[:2]
                    == [
                        {
                            "match": {
                                "op": "==",
                                "left": {"meta": {"key": interface}},
                                "right": self.lan_interface,
                            }
                        },
                        {
                            "match": {
                                "op": "==",
                                "left": payload[0]
                                if len(payload) == 1
                                else {"concat": payload},
                                "right": "@" + set_name,
                            }
                        },
                    ]
                    and expr[-1] == {"drop": None}
                )
                counter = expr[2]["counter"]
                counters[f"{interface} {set_name}"] = {
                    "packets": int(counter["packets"]),
                    "bytes": int(counter["bytes"]),
                }
            ipv6_ok, ipv6_counters = ipv6.inspect_rules(sets, rules[4:])
            structure &= ipv6_ok
            counters.update(ipv6_counters)
            if self.ipv6_forward_mark is not None and (ipv6.macs or ipv6.pairs):
                ipv6_ok, ipv6_counters = self._inspect_ipv6_egress(ipv6)
                structure &= ipv6_ok
                counters.update(ipv6_counters)
        except (KeyError, TypeError, IndexError, ValueError) as exc:
            raise NftablesError("Unexpected nftables table format") from exc
        return {
            "verified": bool(
                structure
                and actual == tuple(sorted(devices))
                and pairs == tuple(sorted(destinations))
            ),
            "devices": actual,
            "destinations": pairs,
            "counters": counters,
        }

    def _owned_table_handles(self) -> tuple[int | None, int | None]:
        result = self._run_command(
            [self.binary, "--json", "--handle", "list", "tables"],
            operation="cannot inspect nftables tables",
        )
        if result.returncode != 0:
            raise NftablesError(
                f"cannot inspect nftables tables: {result.stderr.strip()}"
            )
        try:
            document = json.loads(result.stdout)
            entries = document["nftables"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise NftablesError(
                "nft returned invalid JSON while listing tables"
            ) from exc
        if not isinstance(entries, list):
            raise NftablesError("nft returned invalid JSON while listing tables")
        tables = [
            entry["table"]
            for entry in entries
            if isinstance(entry, dict) and isinstance(entry.get("table"), dict)
        ]
        return (
            self._table_handle(tables, NFT_FAMILY, NFT_TABLE, required=True),
            self._table_handle(
                tables,
                "netdev",
                IPV6_EGRESS_TABLE,
                required=self.ipv6_forward_mark is not None,
            ),
        )

    @staticmethod
    def _table_handle(tables, family, name, *, required):
        matches = [
            t for t in tables if t.get("family") == family and t.get("name") == name
        ]
        if not matches:
            return None
        if len(matches) != 1:
            raise NftablesError("nft returned duplicate inet dcnmc tables")
        table = matches[0]
        if table.get("comment") != NFT_OWNER_COMMENT:
            if not required:
                return None
            raise NftablesError(
                "refusing to replace existing inet dcnmc table without the "
                "dcnmc ownership marker"
            )
        handle = table.get("handle")
        if isinstance(handle, bool) or not isinstance(handle, int) or handle <= 0:
            raise NftablesError(
                "owned inet dcnmc table has no valid kernel handle; "
                "refusing replacement"
            )
        return handle

    def _run_command(
        self,
        arguments: Sequence[str],
        *,
        input_text: str | None = None,
        operation: str,
    ) -> CommandResult:
        try:
            return self.runner.run(arguments, input_text=input_text)
        except (OSError, subprocess.TimeoutExpired, TimeoutError) as exc:
            raise NftablesError(f"{operation}: {type(exc).__name__}: {exc}") from exc

    def render_ruleset(
        self,
        *,
        owned_table_handle: int | None,
        blocked_devices: Sequence[str],
        blocked_destinations: Sequence[tuple[str, str]],
        ipv6_macs: Sequence[str] = (),
        ipv6_pairs: Sequence[tuple[str, str]] = (),
        ipv6_handle: int | None = None,
    ) -> str:
        safe_devices = tuple(
            str(_parse_ipv4(value, "blocked device")) for value in blocked_devices
        )
        safe_destinations = tuple(
            (
                str(_parse_ipv4(device, "blocked device")),
                str(_parse_ipv4(destination, "blocked destination")),
            )
            for device, destination in blocked_destinations
        )
        lines: list[str] = []
        if owned_table_handle is not None:
            if (
                isinstance(owned_table_handle, bool)
                or not isinstance(owned_table_handle, int)
                or owned_table_handle <= 0
            ):
                raise PolicyValidationError("owned nftables table handle is invalid")
            lines.append(f"delete table {NFT_FAMILY} handle {owned_table_handle}")
        # ``create`` is deliberately used instead of the ruleset block's
        # implicit ``add`` semantics. If a same-named table appears after the
        # ownership inspection, creation fails and nft rolls back this entire
        # transaction before any application-owned object can be installed.
        lines.append(
            f"create table {NFT_FAMILY} {NFT_TABLE} "
            f'{{ comment "{NFT_OWNER_COMMENT}"; }}'
        )
        device_set = (
            f"add set {NFT_FAMILY} {NFT_TABLE} blocked_devices {{ type ipv4_addr;"
        )
        if safe_devices:
            elements = ", ".join(safe_devices)
            device_set += f" elements = {{ {elements} }};"
        lines.append(device_set + " }")
        destination_set = (
            f"add set {NFT_FAMILY} {NFT_TABLE} blocked_device_destinations "
            "{ type ipv4_addr . ipv4_addr;"
        )
        if safe_destinations:
            pairs = ", ".join(
                f"{device} . {destination}" for device, destination in safe_destinations
            )
            destination_set += f" elements = {{ {pairs} }};"
        lines.append(destination_set + " }")
        interface = self.lan_interface
        lines.extend(
            [
                (
                    f"add chain {NFT_FAMILY} {NFT_TABLE} forward "
                    "{ type filter hook forward priority -10; policy accept; }"
                ),
                (
                    f"add rule {NFT_FAMILY} {NFT_TABLE} forward "
                    f'iifname "{interface}" ip saddr @blocked_devices '
                    'counter drop comment "dcnmc blocked device outbound"'
                ),
                (
                    f"add rule {NFT_FAMILY} {NFT_TABLE} forward "
                    f'oifname "{interface}" ip daddr @blocked_devices '
                    'counter drop comment "dcnmc blocked device inbound"'
                ),
                (
                    f"add rule {NFT_FAMILY} {NFT_TABLE} forward "
                    f'iifname "{interface}" ip saddr . ip daddr '
                    "@blocked_device_destinations counter drop "
                    'comment "dcnmc blocked device destination outbound"'
                ),
                (
                    f"add rule {NFT_FAMILY} {NFT_TABLE} forward "
                    f'oifname "{interface}" ip daddr . ip saddr '
                    "@blocked_device_destinations counter drop "
                    'comment "dcnmc blocked device destination inbound"'
                ),
                "",
            ]
        )
        if ipv6_handle is not None and (
            type(ipv6_handle) is not int or ipv6_handle <= 0
        ):
            raise PolicyValidationError("invalid owned IPv6 nftables table handle")
        self._ipv6_rules(ipv6_macs, ipv6_pairs).append(lines, ipv6_handle=ipv6_handle)
        return "\n".join(lines) + ("" if lines[-1] == "" else "\n")

    def _ipv6_rules(self, macs, pairs):
        if pairs and self.ipv6_forward_mark is None:
            raise PolicyValidationError(
                "IPv6 destination enforcement requires an egress hook"
            )
        try:
            return IPv6Rules(
                self.lan_interface,
                tuple(sorted({normalize_mac(mac) for mac in macs})),
                tuple(
                    sorted(
                        {
                            (normalize_mac(mac), str(IPv6Address(ip)))
                            for mac, ip in pairs
                        }
                    )
                ),
                self.ipv6_forward_mark,
            )
        except ValueError as exc:
            raise PolicyValidationError("invalid IPv6 policy address") from exc

    def _inspect_ipv6_egress(self, ipv6):
        result = self._run_command(
            [
                self.binary,
                "--json",
                "--handle",
                "list",
                "table",
                "netdev",
                IPV6_EGRESS_TABLE,
            ],
            operation="cannot inspect IPv6 LAN egress policy",
        )
        if result.returncode:
            return False, {}
        entries = json.loads(result.stdout)["nftables"]
        tables = [row["table"] for row in entries if "table" in row]
        chains = [row["chain"] for row in entries if "chain" in row]
        sets = {row["set"]["name"]: row["set"] for row in entries if "set" in row}
        rules = [row["rule"] for row in entries if "rule" in row]
        if (
            len(tables) != 1
            or tables[0].get("comment") != NFT_OWNER_COMMENT
            or len(chains) != 1
            or len(sets) != len(tuple(ipv6.sets()))
            or any(
                chains[0].get(k) != v
                for k, v in (
                    ("name", "external_to_lan"),
                    ("dev", self.lan_interface),
                    ("type", "filter"),
                    ("hook", "egress"),
                    ("prio", 0),
                    ("policy", "accept"),
                )
            )
        ):
            return False, {}
        return ipv6.inspect_rules(sets, rules, inbound=True)


class PolicyManager:
    def __init__(
        self,
        *,
        store: PolicyStore,
        internal_network: IPv4Network,
        gateway_ips: frozenset[IPv4Address],
        controller: NftablesController | None,
        identity_store: IdentityStore | None = None,
        ipv6_mac_block: bool = False,
        ipv6_network: IPv6Network | None = None,
    ) -> None:
        self.store = store
        self.internal_network = internal_network
        self.gateway_ips = gateway_ips
        self.controller = controller
        self.identity_store = identity_store
        self.ipv6_mac_block = ipv6_mac_block
        self.ipv6_network = ipv6_network
        self._managed_devices: tuple[int, ...] = ()
        self._managed_destinations: tuple[tuple[int, str], ...] = ()
        self.ipv6_inbound = ipv6_mac_block and (
            controller is not None
            and getattr(controller, "ipv6_forward_mark", None) is not None
        )
        self._lock = RLock()
        self._applied_devices: tuple[str, ...] | None = None
        self._applied_destinations: tuple[tuple[str, str], ...] | None = None
        self._applied_ipv6_macs: tuple[str, ...] = ()
        self._applied_ipv6_pairs: tuple[tuple[str, str], ...] = ()
        self._reconciliation_error: str | None = (
            "nftables enforcement is disabled; existing kernel rules are not "
            "inspected or removed"
            if controller is None
            else "nftables policy has not been reconciled"
        )

    def snapshot(self) -> PolicySnapshot:
        with self._lock:
            logical_devices = self._logical_devices()
            logical_destinations = self._logical_destinations()
            effective_devices, effective_destinations = self._validated_desired_state()
            ipv6_macs = self._desired_ipv6_macs()
            ipv6_pairs = self._desired_ipv6_pairs()
            synchronized = (
                self.controller is not None
                and self._reconciliation_error is None
                and self._applied_devices == effective_devices
                and self._applied_destinations == effective_destinations
                and self._applied_ipv6_macs == ipv6_macs
                and self._applied_ipv6_pairs == ipv6_pairs
            )

            return PolicySnapshot(
                # Preserve the v1 snapshot surface as the effective address
                # policy while exposing logical desired state separately.
                blocked_devices=effective_devices,
                blocked_destinations=effective_destinations,
                blocked_logical_devices=logical_devices,
                blocked_logical_destinations=logical_destinations,
                applied_blocked_devices=self._applied_devices,
                applied_blocked_destinations=self._applied_destinations,
                enforcement_available=self.controller is not None,
                enforcement_synchronized=synchronized,
                enforcement_error=self._reconciliation_error,
                ipv6_mac_block=self.ipv6_mac_block,
                ipv6_blocked_macs=ipv6_macs,
                ipv6_inbound=self.ipv6_inbound,
                ipv6_destination_pairs=ipv6_pairs,
                managed_blocks=self._managed_devices,
                managed_destinations=self._managed_destinations,
            )

    def inspect_kernel(self) -> dict:
        with self._lock:
            if self.controller is None:
                raise EnforcementUnavailable("nftables enforcement is disabled")
            devices, destinations = self._validated_desired_state()
            return self.controller.inspect(
                devices,
                destinations,
                ipv6_macs=self._desired_ipv6_macs(),
                ipv6_pairs=self._desired_ipv6_pairs(),
            )

    def reconcile(self) -> None:
        with self._lock:
            if self.controller is None:
                self._applied_devices = None
                self._applied_destinations = None
                self._reconciliation_error = (
                    "nftables enforcement is disabled; existing kernel rules are "
                    "not inspected or removed"
                )
                return
            try:
                devices, destinations = self._validated_desired_state()
                ipv6_macs = self._desired_ipv6_macs()
                ipv6_pairs = self._desired_ipv6_pairs()
                if ipv6_macs or ipv6_pairs:
                    self.controller.reconcile(
                        devices,
                        destinations,
                        ipv6_macs=ipv6_macs,
                        ipv6_pairs=ipv6_pairs,
                    )
                else:
                    self.controller.reconcile(devices, destinations)
            except (NftablesError, PolicyValidationError) as exc:
                self._reconciliation_error = str(exc)
                raise
            self._applied_devices = devices
            self._applied_destinations = destinations
            self._applied_ipv6_macs = ipv6_macs
            self._applied_ipv6_pairs = ipv6_pairs
            self._reconciliation_error = None

    def project_managed(
        self,
        devices: tuple[int, ...],
        destinations: tuple[tuple[int, str], ...],
        *,
        reapply: bool = False,
    ) -> None:
        with self._lock:
            changed = (devices, destinations) != (
                self._managed_devices,
                self._managed_destinations,
            )
            self._managed_devices, self._managed_destinations = devices, destinations
            if self.controller is not None and (
                changed or reapply or self._reconciliation_error is not None
            ):
                self.reconcile()

    def validate_managed_destination(self, value: str) -> str:
        return (
            self._validate_ipv6_destination(value)
            if ":" in value
            else (self._validate_destination(value))
        )

    def _logical_devices(self) -> tuple[int, ...]:
        return tuple(
            sorted(
                set(self.store.blocked_logical_devices()) | set(self._managed_devices)
            )
        )

    def _logical_destinations(self) -> tuple[tuple[int, str], ...]:
        return tuple(
            sorted(
                set(self.store.blocked_logical_destinations())
                | set(self._managed_destinations)
            )
        )

    def missing_logical_targets(self, known: dict[int, str | None]) -> tuple[int, ...]:
        targets = set(self.store.blocked_logical_devices())
        targets.update(
            device for device, _ in self.store.blocked_logical_destinations()
        )
        return tuple(sorted(targets.difference(known)))

    def set_device_blocked(self, device_ip: str, blocked: bool) -> None:
        with self._lock:
            self._require_enforcement()
            normalized = self._validate_device(device_ip)
            self.store.set_device_blocked(normalized, blocked)
            self._reconcile_persisted()

    def reconcile_identity_change(self) -> None:
        """Move logical policy enforcement when a current address changes."""

        if self._logical_devices() or self._logical_destinations():
            self.reconcile()

    def set_destination_blocked(
        self, device_ip: str, destination_ip: str, blocked: bool
    ) -> None:
        with self._lock:
            self._require_enforcement()
            device = self._validate_device(device_ip)
            destination = self._validate_destination(destination_ip)
            self.store.set_destination_blocked(device, destination, blocked)
            self._reconcile_persisted()

    def set_logical_device_blocked(
        self,
        device_id: int,
        blocked: bool,
        *,
        remove_legacy_ip: str | None = None,
    ) -> None:
        with self._lock:
            self._require_enforcement()
            self._validate_logical_device(device_id)
            self.store.set_logical_device_blocked(device_id, blocked)
            if not blocked and remove_legacy_ip is not None:
                legacy_ip = self._validate_device(remove_legacy_ip)
                self.store.set_device_blocked(legacy_ip, False)
            self._reconcile_persisted()

    def set_logical_destination_blocked(
        self,
        device_id: int,
        destination_ip: str,
        blocked: bool,
        *,
        remove_legacy_ip: str | None = None,
    ) -> None:
        with self._lock:
            self._require_enforcement()
            self._validate_logical_device(device_id)
            ipv6 = ":" in destination_ip
            destination = (
                self._validate_ipv6_destination(destination_ip)
                if ipv6
                else self._validate_destination(destination_ip)
            )
            if (
                ipv6
                and blocked
                and (
                    self.identity_store is None
                    or self.identity_store.device(device_id).mac is None
                )
            ):
                raise PolicyValidationError(
                    "IPv6 destination policy requires a known LAN MAC"
                )
            self.store.set_logical_destination_blocked(device_id, destination, blocked)
            if not blocked and not ipv6 and remove_legacy_ip is not None:
                legacy_ip = self._validate_device(remove_legacy_ip)
                self.store.set_destination_blocked(legacy_ip, destination, False)
            self._reconcile_persisted()

    def _require_enforcement(self) -> None:
        if self.controller is None:
            raise EnforcementUnavailable(
                "nftables enforcement is disabled; no policy change was saved"
            )

    def _reconcile_persisted(self) -> None:
        try:
            self.reconcile()
        except (NftablesError, PolicyValidationError) as exc:
            raise PolicyApplyError(
                f"desired policy was saved but nftables reconciliation failed: {exc}"
            ) from exc

    def _validated_desired_state(
        self,
    ) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
        devices = list(
            self._validate_device(device) for device in self.store.blocked_devices()
        )
        destinations = list(
            (
                self._validate_device(device),
                self._validate_destination(destination),
            )
            for device, destination in self.store.blocked_destinations()
        )
        if self.identity_store is not None:
            for device_id in self._logical_devices():
                devices.extend(
                    self._validate_device(ip)
                    for ip in self.identity_store.current_ips(device_id)
                )
            for device_id, destination in self._logical_destinations():
                if ":" in destination:
                    continue
                safe_destination = self._validate_destination(destination)
                destinations.extend(
                    (self._validate_device(ip), safe_destination)
                    for ip in self.identity_store.current_ips(device_id)
                )
        return tuple(sorted(set(devices))), tuple(sorted(set(destinations)))

    def _desired_ipv6_macs(self) -> tuple[str, ...]:
        if not self.ipv6_mac_block or self.identity_store is None:
            return ()
        targets, _ = self.identity_store.policy_targets()
        addresses = (targets.get(device) for device in self._logical_devices())
        return tuple(sorted({address for address in addresses if address is not None}))

    def _desired_ipv6_pairs(self) -> tuple[tuple[str, str], ...]:
        if not self.ipv6_inbound or self.identity_store is None:
            return ()
        result = set()
        targets, _ = self.identity_store.policy_targets()
        for device, destination in self._logical_destinations():
            if ":" in destination:
                mac = targets.get(device)
                if mac is not None:
                    result.add((mac, self._validate_ipv6_destination(destination)))
        return tuple(sorted(result))

    def _validate_ipv6_destination(self, value: str) -> str:
        if not self.ipv6_inbound or self.ipv6_network is None:
            raise PolicyValidationError(
                "bidirectional IPv6 destination enforcement is disabled"
            )
        try:
            address = IPv6Address(value)
        except ValueError as exc:
            raise PolicyValidationError(
                "destination must be an exact IPv6 address"
            ) from exc
        if (
            address in self.ipv6_network
            or address.scope_id
            or address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address.is_link_local
            or address.ipv4_mapped
        ):
            raise PolicyValidationError(
                "destination must be an external unicast IPv6 address"
            )
        return str(address)

    def _validate_logical_device(self, device_id: int) -> None:
        if (
            isinstance(device_id, bool)
            or not isinstance(device_id, int)
            or device_id <= 0
        ):
            raise PolicyValidationError("logical device identifier is invalid")
        if self.identity_store is None:
            raise PolicyValidationError("logical device identity is unavailable")
        try:
            self.identity_store.device(device_id)
        except KeyError as exc:
            raise PolicyValidationError("logical device does not exist") from exc

    def _validate_device(self, value: str) -> str:
        address = _parse_ipv4(value, "device")
        if (
            address not in self.internal_network
            or address in self.gateway_ips
            or address == self.internal_network.network_address
            or address == self.internal_network.broadcast_address
        ):
            raise PolicyValidationError(
                f"device must be a client address inside {self.internal_network}"
            )
        return str(address)

    def _validate_destination(self, value: str) -> str:
        address = _parse_ipv4(value, "destination")
        if address in self.internal_network or address in self.gateway_ips:
            raise PolicyValidationError(
                "v1 destination policies only support forwarded destinations "
                "outside the configured internal subnet"
            )
        if (
            address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address == self.internal_network.network_address
            or address == self.internal_network.broadcast_address
        ):
            raise PolicyValidationError(
                "destination must be an exact unicast IPv4 address"
            )
        if address == IPv4Address("255.255.255.255"):
            raise PolicyValidationError(
                "destination must be an exact unicast IPv4 address"
            )
        return str(address)


def _parse_ipv4(value: str, label: str) -> IPv4Address:
    try:
        address = ip_address(value)
    except ValueError as exc:
        raise PolicyValidationError(f"{label} must be an exact IPv4 address") from exc
    if not isinstance(address, IPv4Address):
        raise PolicyValidationError(f"{label} must be an exact IPv4 address")
    return address


def _valid_interface_name(value: str) -> bool:
    return value not in {".", ".."} and _INTERFACE_RE.fullmatch(value) is not None
