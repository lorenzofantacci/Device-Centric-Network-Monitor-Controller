"""Persisted restriction policy and application-owned nftables reconciliation."""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path
from threading import RLock
from typing import Protocol

from .identity import IdentityStore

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


class NftablesController:
    """Atomically replaces only the application-owned ``inet dcnmc`` table."""

    def __init__(
        self,
        *,
        binary: str | Path,
        lan_interface: str,
        runner: CommandRunner | None = None,
    ) -> None:
        self.binary = str(binary)
        if not _valid_interface_name(lan_interface):
            raise PolicyValidationError("invalid LAN interface name for nftables")
        self.lan_interface = lan_interface
        self.runner = runner or SubprocessCommandRunner()

    def reconcile(
        self,
        blocked_devices: Sequence[str],
        blocked_destinations: Sequence[tuple[str, str]],
    ) -> str:
        owned_table_handle = self._owned_table_handle()
        ruleset = self.render_ruleset(
            owned_table_handle=owned_table_handle,
            blocked_devices=blocked_devices,
            blocked_destinations=blocked_destinations,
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

    def _owned_table_handle(self) -> int | None:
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
        matches = [
            entry["table"]
            for entry in entries
            if isinstance(entry, dict)
            and isinstance(entry.get("table"), dict)
            and entry["table"].get("family") == NFT_FAMILY
            and entry["table"].get("name") == NFT_TABLE
        ]
        if not matches:
            return None
        if len(matches) != 1:
            raise NftablesError("nft returned duplicate inet dcnmc tables")
        table = matches[0]
        if table.get("comment") != NFT_OWNER_COMMENT:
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
        return "\n".join(lines)


class PolicyManager:
    def __init__(
        self,
        *,
        store: PolicyStore,
        internal_network: IPv4Network,
        gateway_ips: frozenset[IPv4Address],
        controller: NftablesController | None,
        identity_store: IdentityStore | None = None,
    ) -> None:
        self.store = store
        self.internal_network = internal_network
        self.gateway_ips = gateway_ips
        self.controller = controller
        self.identity_store = identity_store
        self._lock = RLock()
        self._applied_devices: tuple[str, ...] | None = None
        self._applied_destinations: tuple[tuple[str, str], ...] | None = None
        self._reconciliation_error: str | None = (
            "nftables enforcement is disabled; existing kernel rules are not "
            "inspected or removed"
            if controller is None
            else "nftables policy has not been reconciled"
        )

    def snapshot(self) -> PolicySnapshot:
        with self._lock:
            logical_devices = self.store.blocked_logical_devices()
            logical_destinations = self.store.blocked_logical_destinations()
            effective_devices, effective_destinations = self._validated_desired_state()
            synchronized = (
                self.controller is not None
                and self._reconciliation_error is None
                and self._applied_devices == effective_devices
                and self._applied_destinations == effective_destinations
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
                self.controller.reconcile(devices, destinations)
            except (NftablesError, PolicyValidationError) as exc:
                self._reconciliation_error = str(exc)
                raise
            self._applied_devices = devices
            self._applied_destinations = destinations
            self._reconciliation_error = None

    def set_device_blocked(self, device_ip: str, blocked: bool) -> None:
        with self._lock:
            self._require_enforcement()
            normalized = self._validate_device(device_ip)
            self.store.set_device_blocked(normalized, blocked)
            self._reconcile_persisted()

    def reconcile_identity_change(self) -> None:
        """Move logical policy enforcement when a current address changes."""

        if (
            self.store.blocked_logical_devices()
            or self.store.blocked_logical_destinations()
        ):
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
            destination = self._validate_destination(destination_ip)
            self.store.set_logical_destination_blocked(device_id, destination, blocked)
            if not blocked and remove_legacy_ip is not None:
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
            for device_id in self.store.blocked_logical_devices():
                self._validate_logical_device(device_id)
                devices.extend(
                    self._validate_device(ip)
                    for ip in self.identity_store.current_ips(device_id)
                )
            for device_id, destination in self.store.blocked_logical_destinations():
                self._validate_logical_device(device_id)
                safe_destination = self._validate_destination(destination)
                destinations.extend(
                    (self._validate_device(ip), safe_destination)
                    for ip in self.identity_store.current_ips(device_id)
                )
        return tuple(sorted(set(devices))), tuple(sorted(set(destinations)))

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
