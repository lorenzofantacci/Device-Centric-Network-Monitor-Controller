"""Persistent device identity and dnsmasq lease observations.

MAC addresses are treated as strong local observations for the supported
Ethernet LAN, not as universally permanent identifiers.  Original IP evidence
is retained as temporal address history and may be associated with different
devices at different times.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
import uuid
from collections import defaultdict
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, ip_address
from pathlib import Path
from threading import RLock

from .database import database_busy

LOG = logging.getLogger("dcnmc.identity")
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")


class IdentityCapacityError(RuntimeError):
    """No further logical device fits the configured bounded capacity."""


@dataclass(frozen=True, slots=True)
class DnsmasqLease:
    expires_at: float | None
    mac: str
    ip: str
    hostname: str | None
    client_id: str | None


@dataclass(frozen=True, slots=True)
class AddressObservation:
    ip: str
    first_seen: float
    last_seen: float
    current: bool
    source: str
    lease_expires_at: float | None


@dataclass(frozen=True, slots=True)
class HostnameObservation:
    hostname: str
    first_seen: float
    last_seen: float


@dataclass(frozen=True, slots=True)
class DeviceIdentity:
    device_id: int
    stable_id: str
    mac: str | None
    first_seen: float
    last_seen: float
    alias: str | None
    current_ip: str | None
    addresses: tuple[AddressObservation, ...]
    hostnames: tuple[HostnameObservation, ...]
    ipv6_addresses: tuple[str, ...] = ()

    @property
    def dhcp_hostname(self) -> str | None:
        return self.hostnames[0].hostname if self.hostnames else None

    @property
    def display_name(self) -> str:
        return (
            self.alias
            or self.dhcp_hostname
            or self.mac
            or self.current_ip
            or self.stable_id
        )


@dataclass(frozen=True, slots=True)
class IdentityObservationResult:
    identity: DeviceIdentity
    current_address_changed: bool


@dataclass(frozen=True, slots=True)
class LeaseIngestResult:
    parsed: int
    active: int
    expired: int
    malformed: int
    current_address_changes: int


def normalize_mac(value: str) -> str:
    normalized = value.strip().lower().replace("-", ":")
    if not _MAC_RE.fullmatch(normalized):
        raise ValueError("invalid MAC address")
    first_octet = int(normalized[:2], 16)
    if normalized == "00:00:00:00:00:00" or first_octet & 1:
        raise ValueError("MAC address must be an individual unicast address")
    return normalized


def parse_dnsmasq_leases(text: str) -> tuple[tuple[DnsmasqLease, ...], tuple[str, ...]]:
    """Parse dnsmasq's five-column lease file without trusting malformed rows."""

    leases: list[DnsmasqLease] = []
    errors: list[str] = []
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) != 5:
            errors.append(f"line {line_number}: expected 5 fields")
            continue
        expiry_text, mac_text, ip_text, hostname_text, client_id_text = fields
        try:
            expiry = int(expiry_text, 10)
            if not 0 <= expiry <= 2**63 - 1:
                raise ValueError("lease expiry is outside the supported range")
            expires_at = None if expiry == 0 else float(expiry)
            mac = normalize_mac(mac_text)
            address = ip_address(ip_text)
            if not isinstance(address, IPv4Address):
                raise ValueError("not IPv4")
            if hostname_text != "*" and len(hostname_text) > 255:
                raise ValueError("hostname is too long")
        except ValueError as exc:
            errors.append(f"line {line_number}: {exc}")
            continue
        leases.append(
            DnsmasqLease(
                expires_at=expires_at,
                mac=mac,
                ip=str(address),
                hostname=None if hostname_text == "*" else hostname_text,
                client_id=None if client_id_text == "*" else client_id_text,
            )
        )
    return tuple(leases), tuple(errors)


class IdentityStore:
    """Additive SQLite identity schema shared with the existing policy DB."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        internal_network: IPv4Network,
        gateway_ips: frozenset[IPv4Address],
        device_capacity: int = 4096,
        packet_current_address_seconds: float = 3600.0,
        protected_device_ids: Callable[[], frozenset[int]] | None = None,
        timeout: float = 5.0,
        expire_on_read: bool = True,
    ) -> None:
        self.path = Path(database_path)
        self.internal_network = internal_network
        self.gateway_ips = gateway_ips
        self.device_capacity = device_capacity
        self.packet_current_address_seconds = packet_current_address_seconds
        self.protected_device_ids = protected_device_ids
        self._expire_on_read = expire_on_read
        self.pruned_devices_total = 0
        self.capacity_rejections = 0
        if str(database_path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            str(database_path),
            check_same_thread=False,
            isolation_level=None,
            timeout=timeout,
        )
        self._connection.row_factory = sqlite3.Row
        with self._connection:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS identity_schema (
                    version INTEGER NOT NULL
                );
                INSERT INTO identity_schema(version)
                    SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM identity_schema);

                CREATE TABLE IF NOT EXISTS devices (
                    device_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stable_id TEXT NOT NULL UNIQUE,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    alias TEXT
                );
                CREATE TABLE IF NOT EXISTS device_macs (
                    mac TEXT PRIMARY KEY,
                    device_id INTEGER NOT NULL REFERENCES devices(device_id),
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS device_macs_by_device
                    ON device_macs(device_id, last_seen DESC);
                CREATE TABLE IF NOT EXISTS device_addresses (
                    address_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id INTEGER NOT NULL REFERENCES devices(device_id),
                    ip TEXT NOT NULL,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    current INTEGER NOT NULL DEFAULT 0 CHECK(current IN (0, 1)),
                    source TEXT NOT NULL CHECK(source IN ('packet', 'dhcp')),
                    lease_expires_at REAL,
                    UNIQUE(device_id, ip)
                );
                CREATE INDEX IF NOT EXISTS device_addresses_current_ip
                    ON device_addresses(ip, current);
                CREATE TABLE IF NOT EXISTS device_hostnames (
                    device_id INTEGER NOT NULL REFERENCES devices(device_id),
                    hostname TEXT NOT NULL,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    PRIMARY KEY(device_id, hostname)
                );
                CREATE TABLE IF NOT EXISTS device_groups (
                    device_id INTEGER PRIMARY KEY REFERENCES devices(device_id),
                    group_name TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS device_ipv6_addresses (
                    device_id INTEGER NOT NULL REFERENCES devices(device_id),
                    ip TEXT NOT NULL,
                    last_seen REAL NOT NULL,
                    PRIMARY KEY(device_id, ip)
                );
                CREATE TABLE IF NOT EXISTS device_identity_links (
                    smaller INTEGER NOT NULL REFERENCES devices(device_id),
                    larger INTEGER NOT NULL REFERENCES devices(device_id),
                    note TEXT NOT NULL,
                    created REAL NOT NULL,
                    PRIMARY KEY (smaller, larger),
                    CHECK(smaller < larger)
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    @contextmanager
    def without_busy_wait(self):
        """Use while holding a caller lock shared with live packet processing."""
        with self._lock:
            (previous,) = self._connection.execute("PRAGMA busy_timeout").fetchone()
            self._connection.execute("PRAGMA busy_timeout=0")
            try:
                yield
            finally:
                self._connection.execute(f"PRAGMA busy_timeout={previous}")

    def groups(self) -> dict[int, str]:
        with self._lock:
            return dict(
                self._connection.execute(
                    "SELECT device_id, group_name FROM device_groups"
                )
            )

    def policy_targets(self) -> tuple[dict[int, str | None], dict[int, str]]:
        """Read IDs, shaping MACs and policy groups from one SQLite snapshot."""
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT d.device_id, g.group_name, (
                    SELECT mac FROM device_macs m WHERE m.device_id=d.device_id
                    ORDER BY last_seen DESC LIMIT 1
                ) FROM devices d LEFT JOIN device_groups g USING(device_id)
                """
            ).fetchall()
        return (
            {device: mac for device, _, mac in rows},
            {device: group for device, group, _ in rows if group is not None},
        )

    def set_profile(self, device_id: int, alias: str, group: str) -> None:
        alias, group = alias.strip(), group.strip()
        if (
            len(alias) > 64
            or len(group) > 48
            or any(not char.isprintable() for char in alias + group)
        ):
            raise ValueError("Name and group must be short, printable text.")
        # Identity writes normally use autocommit. Save this pair atomically.
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            with self._connection:
                if not self._connection.execute(
                    "UPDATE devices SET alias=? WHERE device_id=?",
                    (alias or None, device_id),
                ).rowcount:
                    raise KeyError(device_id)
                if group:
                    self._connection.execute(
                        "INSERT INTO device_groups VALUES (?,?) "
                        "ON CONFLICT(device_id) DO UPDATE SET "
                        "group_name=excluded.group_name",
                        (device_id, group),
                    )
                else:
                    self._connection.execute(
                        "DELETE FROM device_groups WHERE device_id=?", (device_id,)
                    )

    def link_identities(self, first: int, second: int, note: str) -> None:
        note = note.strip()
        if (
            any(
                type(value) is not int or not 0 < value < 2**63
                for value in (first, second)
            )
            or first == second
            or not 1 <= len(note) <= 160
            or not note.isprintable()
        ):
            raise ValueError(
                "Choose a distinct device ID and enter a short evidence note"
            )
        a, b = sorted((first, second))
        with self._lock, self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            count = self._connection.execute(
                "SELECT count(*) FROM devices WHERE device_id IN (?,?)", (a, b)
            ).fetchone()[0]
            if count != 2:
                raise ValueError("Both device IDs must already exist")
            if (
                self._connection.execute(
                    "SELECT count(*) FROM device_identity_links"
                ).fetchone()[0]
                >= 1024
            ):
                raise ValueError("Identity association capacity reached")
            self._connection.execute(
                "INSERT INTO device_identity_links VALUES(?,?,?,?) "
                "ON CONFLICT(smaller,larger) DO NOTHING",
                (a, b, note, time.time()),
            )

    def unlink_identities(self, first: int, second: int) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                "DELETE FROM device_identity_links WHERE smaller=? AND larger=?",
                tuple(sorted((first, second))),
            )

    def linked_identities(self, device_id: int) -> tuple[tuple[int, str], ...]:
        with self._lock:
            return tuple(
                tuple(row)
                for row in self._connection.execute(
                    "SELECT CASE WHEN smaller=? THEN larger ELSE smaller END, note "
                    "FROM device_identity_links WHERE smaller=? OR larger=? "
                    "ORDER BY created DESC",
                    (device_id, device_id, device_id),
                )
            )

    def observe_packet(
        self, mac: str | None, ip: str, observed_at: float
    ) -> IdentityObservationResult:
        normalized_mac: str | None = None
        if mac:
            try:
                normalized_mac = normalize_mac(mac)
            except ValueError:
                # Link-layer metadata can be absent, broadcast, or malformed.
                # It remains safe to retain address evidence without asserting
                # an invalid MAC identity.
                LOG.debug("ignored invalid packet MAC observation %r", mac)
        return self._observe(normalized_mac, ip, observed_at, source="packet")

    def touch_observations(self, updates: list[tuple[int, str, str, float]]) -> None:
        """Persist repeated observations without creating or moving a claim."""
        if not updates:
            return
        with self._lock, self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            for device, mac, ip, timestamp in updates:
                if ":" in ip:
                    where = ""
                    table = "device_ipv6_addresses"
                    parameters = (timestamp, device, ip)
                else:
                    table = "device_addresses"
                    where = (
                        " AND current=1"
                        " AND (lease_expires_at IS NULL OR lease_expires_at>?)"
                    )
                    parameters = (timestamp, device, ip, timestamp)
                updated = self._connection.execute(
                    f"UPDATE {table} SET last_seen=max(last_seen, ?) "
                    "WHERE device_id=? AND ip=?" + where,
                    parameters,
                )
                if updated.rowcount:
                    self._connection.execute(
                        "UPDATE devices SET last_seen=max(last_seen, ?) "
                        "WHERE device_id=?",
                        (timestamp, device),
                    )
                    self._connection.execute(
                        "UPDATE device_macs SET last_seen=max(last_seen, ?) "
                        "WHERE device_id=? AND mac=?",
                        (timestamp, device, mac),
                    )

    def observe_lease(
        self, lease: DnsmasqLease, observed_at: float
    ) -> IdentityObservationResult:
        result = self._observe(
            lease.mac,
            lease.ip,
            observed_at,
            source="dhcp",
            lease_expires_at=lease.expires_at,
        )
        if lease.hostname:
            with self._lock, self._connection:
                self._connection.execute(
                    """
                    INSERT INTO device_hostnames(
                        device_id, hostname, first_seen, last_seen
                    )
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(device_id, hostname) DO UPDATE SET
                        first_seen = min(first_seen, excluded.first_seen),
                        last_seen = max(last_seen, excluded.last_seen)
                    """,
                    (
                        result.identity.device_id,
                        lease.hostname,
                        observed_at,
                        observed_at,
                    ),
                )
            result = IdentityObservationResult(
                self.device(result.identity.device_id, now=observed_at),
                result.current_address_changed,
            )
        return result

    def observe_ipv6_packet(
        self, mac: str, ip: str, observed_at: float
    ) -> DeviceIdentity:
        mac = normalize_mac(mac)
        ip = str(IPv6Address(ip))
        with self._lock, self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            row = self._connection.execute(
                "SELECT device_id FROM device_macs WHERE mac = ?", (mac,)
            ).fetchone()
            if row is None:
                device_id = self._create_device(f"mac:{mac}", observed_at)
                self._connection.execute(
                    "INSERT INTO device_macs VALUES (?, ?, ?, ?)",
                    (mac, device_id, observed_at, observed_at),
                )
            else:
                device_id = int(row[0])
                self._connection.execute(
                    "UPDATE device_macs SET last_seen = max(last_seen, ?) "
                    "WHERE mac = ?",
                    (observed_at, mac),
                )
            self._connection.execute(
                "UPDATE devices SET last_seen = max(last_seen, ?) WHERE device_id = ?",
                (observed_at, device_id),
            )
            self._connection.execute(
                """INSERT INTO device_ipv6_addresses VALUES (?, ?, ?)
                   ON CONFLICT(device_id, ip) DO UPDATE
                   SET last_seen = max(last_seen, excluded.last_seen)""",
                (device_id, ip, observed_at),
            )
            self._connection.execute(
                """DELETE FROM device_ipv6_addresses WHERE device_id = ? AND ip IN (
                    SELECT ip FROM device_ipv6_addresses WHERE device_id = ?
                    ORDER BY last_seen DESC, ip LIMIT -1 OFFSET 16)""",
                (device_id, device_id),
            )
            return self._identity_from_row(
                self._connection.execute(
                    "SELECT * FROM devices WHERE device_id = ?", (device_id,)
                ).fetchone()
            )

    def ingest_dnsmasq_text(
        self, text: str, *, now: float | None = None
    ) -> LeaseIngestResult:
        observed_at = time.time() if now is None else now
        leases, errors = parse_dnsmasq_leases(text)
        for error in errors:
            LOG.warning("ignored malformed dnsmasq lease: %s", error)
        active = 0
        expired = 0
        changes = 0
        # Last row wins for a duplicate MAC or IP, matching the current snapshot
        # semantics without multiplying history rows.
        selected: dict[str, DnsmasqLease] = {}
        for lease in leases:
            selected[lease.mac] = lease
        for lease in selected.values():
            if lease.expires_at is not None and lease.expires_at <= observed_at:
                expired += 1
                continue
            try:
                result = self.observe_lease(lease, observed_at)
            except ValueError as exc:
                LOG.warning(
                    "ignored out-of-scope dnsmasq lease for %s: %s", lease.ip, exc
                )
                continue
            except IdentityCapacityError as exc:
                LOG.warning("ignored dnsmasq lease for %s: %s", lease.ip, exc)
                continue
            active += 1
            changes += int(result.current_address_changed)
        changes += self.expire_leases(observed_at)
        return LeaseIngestResult(len(leases), active, expired, len(errors), changes)

    def read_dnsmasq_file(
        self, path: str | Path, *, now: float | None = None
    ) -> LeaseIngestResult:
        return self.ingest_dnsmasq_text(Path(path).read_text(encoding="utf-8"), now=now)

    def expire_leases(self, now: float | None = None) -> int:
        timestamp = time.time() if now is None else now
        with self._lock:
            dhcp_due = (
                self._connection.execute(
                    """SELECT 1 FROM device_addresses
                       WHERE current = 1 AND source = 'dhcp'
                    AND lease_expires_at <= ? LIMIT 1""",
                    (timestamp,),
                ).fetchone()
                is not None
            )
            packet_due = self._has_stale_packet_current(timestamp)
            if not dhcp_due and not packet_due:
                return 0
            try:
                with self._connection:
                    # Keep policy lookup and retirement in one transaction.
                    self._connection.execute("BEGIN IMMEDIATE")
                    expired = 0
                    if dhcp_due:
                        cursor = self._connection.execute(
                            """
                            UPDATE device_addresses
                            SET current = 0
                            WHERE current = 1 AND source = 'dhcp'
                              AND lease_expires_at <= ?
                            """,
                            (timestamp,),
                        )
                        expired += max(0, cursor.rowcount)
                    if packet_due:
                        expired += self._expire_stale_packet_currents(timestamp)
            except sqlite3.OperationalError as exc:
                if not database_busy(exc):
                    raise
                # Another writer holds the database; expiry is opportunistic
                # and defers to the next poll instead of failing the
                # management read path that triggered it.
                return 0
            return expired

    def _has_stale_packet_current(self, timestamp: float) -> bool:
        horizon = self.packet_current_address_seconds
        if horizon <= 0:
            return False
        return (
            self._connection.execute(
                """
                SELECT 1 FROM device_addresses
                WHERE current = 1 AND source = 'packet' AND last_seen <= ?
                LIMIT 1
                """,
                (timestamp - horizon,),
            ).fetchone()
            is not None
        )

    def _expire_stale_packet_currents(self, timestamp: float) -> int:
        """Retire packet-sourced current addresses after inactivity.

        DHCP-leased addresses follow their own lease expiry, and devices
        anchored by desired policy are exempt so a silent blocked device
        stays blocked on its last known address instead of lapsing out of
        the kernel ruleset. Address rows are kept as temporal evidence; only
        the current claim is released.
        """
        horizon = self.packet_current_address_seconds
        if horizon <= 0:
            return 0
        protected = self._protected_ids()
        if protected is None:
            return 0
        params: list[object] = [timestamp - horizon]
        clause = ""
        if protected:
            marks = ",".join("?" * len(protected))
            clause = f" AND device_id NOT IN ({marks})"  # noqa: S608 - fixed literal
            params.extend(sorted(protected))
        rows = self._connection.execute(
            f"""
            SELECT address_id FROM device_addresses
            WHERE current = 1 AND source = 'packet' AND last_seen <= ?
            {clause}
            ORDER BY last_seen ASC
            LIMIT 256
            """,  # noqa: S608 - clause is a fixed internal literal
            params,
        ).fetchall()
        ids = [int(row["address_id"]) for row in rows]
        if not ids:
            return 0
        marks = ",".join("?" * len(ids))
        cursor = self._connection.execute(
            f"UPDATE device_addresses SET current = 0 WHERE address_id IN ({marks})",
            ids,
        )
        return max(0, cursor.rowcount)

    def devices(
        self, *, now: float | None = None, expire: bool = True
    ) -> tuple[DeviceIdentity, ...]:
        timestamp = time.time() if now is None else now
        if expire and self._expire_on_read:
            self.expire_leases(timestamp)
        # Read the whole snapshot with a fixed number of queries. Calling
        # device() per row repeats lease expiry and four child-table queries
        # for every device, which is the dominant management-path cost on a
        # populated LAN.
        with self._lock:
            device_rows = self._connection.execute(
                "SELECT * FROM devices ORDER BY last_seen DESC, device_id"
            ).fetchall()
            if not device_rows:
                return ()
            mac_rows = self._connection.execute(
                """
                SELECT device_id, mac FROM device_macs
                ORDER BY device_id, last_seen DESC
                """
            ).fetchall()
            address_rows = self._connection.execute(
                """
                SELECT device_id, ip, first_seen, last_seen, current, source,
                       lease_expires_at
                FROM device_addresses
                ORDER BY device_id, current DESC, last_seen DESC, ip
                """
            ).fetchall()
            hostname_rows = self._connection.execute(
                """
                SELECT device_id, hostname, first_seen, last_seen
                FROM device_hostnames
                ORDER BY device_id, last_seen DESC, hostname
                """
            ).fetchall()
            ipv6_rows = self._connection.execute(
                """
                SELECT device_id, ip FROM device_ipv6_addresses
                ORDER BY device_id, last_seen DESC, ip
                """
            ).fetchall()
        macs: dict[int, str] = {}
        for row in mac_rows:
            macs.setdefault(int(row["device_id"]), str(row["mac"]))
        addresses: dict[int, list[AddressObservation]] = defaultdict(list)
        for row in address_rows:
            addresses[int(row["device_id"])].append(
                AddressObservation(
                    ip=str(row["ip"]),
                    first_seen=float(row["first_seen"]),
                    last_seen=float(row["last_seen"]),
                    current=bool(row["current"]),
                    source=str(row["source"]),
                    lease_expires_at=(
                        None
                        if row["lease_expires_at"] is None
                        else float(row["lease_expires_at"])
                    ),
                )
            )
        hostnames: dict[int, list[HostnameObservation]] = defaultdict(list)
        for row in hostname_rows:
            hostnames[int(row["device_id"])].append(
                HostnameObservation(
                    hostname=str(row["hostname"]),
                    first_seen=float(row["first_seen"]),
                    last_seen=float(row["last_seen"]),
                )
            )
        ipv6_addresses: dict[int, list[str]] = defaultdict(list)
        for row in ipv6_rows:
            ipv6_addresses[int(row["device_id"])].append(str(row["ip"]))
        result = []
        for row in device_rows:
            device_id = int(row["device_id"])
            device_addresses = tuple(addresses.get(device_id, ()))
            result.append(
                DeviceIdentity(
                    device_id=device_id,
                    stable_id=str(row["stable_id"]),
                    mac=macs.get(device_id),
                    first_seen=float(row["first_seen"]),
                    last_seen=float(row["last_seen"]),
                    alias=None if row["alias"] is None else str(row["alias"]),
                    current_ip=next(
                        (item.ip for item in device_addresses if item.current), None
                    ),
                    addresses=device_addresses,
                    hostnames=tuple(hostnames.get(device_id, ())),
                    ipv6_addresses=tuple(ipv6_addresses.get(device_id, ())),
                )
            )
        return tuple(result)

    def device(
        self, identifier: int | str, *, now: float | None = None
    ) -> DeviceIdentity:
        timestamp = time.time() if now is None else now
        if self._expire_on_read:
            self.expire_leases(timestamp)
        with self._lock:
            if isinstance(identifier, int) or str(identifier).isdigit():
                row = self._connection.execute(
                    "SELECT * FROM devices WHERE device_id = ?", (int(identifier),)
                ).fetchone()
            else:
                row = self._connection.execute(
                    "SELECT * FROM devices WHERE stable_id = ?", (str(identifier),)
                ).fetchone()
            if row is None:
                raise KeyError(identifier)
            return self._identity_from_row(row)

    def device_for_ip(
        self, ip: str, *, current_only: bool = False
    ) -> DeviceIdentity | None:
        normalized = self._validate_client_ip(ip)
        with self._lock:
            clause = "AND a.current = 1" if current_only else ""
            row = self._connection.execute(
                f"""
                SELECT d.* FROM devices d
                JOIN device_addresses a ON a.device_id = d.device_id
                WHERE a.ip = ? {clause}
                ORDER BY a.current DESC, a.last_seen DESC LIMIT 1
                """,  # noqa: S608 - clause is a fixed internal literal
                (normalized,),
            ).fetchone()
            return None if row is None else self._identity_from_row(row)

    def current_ips(self, device_id: int) -> tuple[str, ...]:
        if self._expire_on_read:
            self.expire_leases()
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT ip FROM device_addresses
                WHERE device_id = ? AND current = 1
                ORDER BY ip
                """,
                (device_id,),
            ).fetchall()
        return tuple(str(row[0]) for row in rows)

    def _observe(
        self,
        mac: str | None,
        ip: str,
        observed_at: float,
        *,
        source: str,
        lease_expires_at: float | None = None,
    ) -> IdentityObservationResult:
        normalized_ip = self._validate_client_ip(ip)
        normalized_mac = normalize_mac(mac) if mac else None
        with self._lock, self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            device_id = self._find_or_create_device(
                normalized_mac, normalized_ip, observed_at
            )
            previous = tuple(
                str(row[0])
                for row in self._connection.execute(
                    """
                    SELECT ip FROM device_addresses
                    WHERE device_id = ? AND current = 1
                    """,
                    (device_id,),
                ).fetchall()
            )
            current_row = self._connection.execute(
                """
                SELECT ip, last_seen, source, lease_expires_at
                FROM device_addresses
                WHERE device_id = ? AND current = 1
                ORDER BY last_seen DESC LIMIT 1
                """,
                (device_id,),
            ).fetchone()
            protected_dhcp = bool(
                source == "packet"
                and current_row is not None
                and str(current_row["ip"]) != normalized_ip
                and str(current_row["source"]) == "dhcp"
                and (
                    current_row["lease_expires_at"] is None
                    or float(current_row["lease_expires_at"]) > observed_at
                )
            )
            # An active DHCP lease is the authoritative current-address claim.
            # Authoritative lease-file reuse clears the previous binding, but a
            # stray or spoofed frame from a different MAC must never displace
            # another device's active lease: logical policy blocks resolve only
            # through current addresses, so such a displacement would suppress
            # an existing kernel block until the victim's next packet restored
            # it, and would churn nftables on every alternating frame.
            foreign_dhcp = False
            if source == "packet":
                foreign_dhcp = (
                    self._connection.execute(
                        """
                        SELECT 1 FROM device_addresses
                        WHERE ip = ? AND device_id <> ?
                          AND current = 1 AND source = 'dhcp'
                          AND (lease_expires_at IS NULL
                               OR lease_expires_at > ?)
                        LIMIT 1
                        """,
                        (normalized_ip, device_id, observed_at),
                    ).fetchone()
                    is not None
                )
            becomes_current = (
                not protected_dhcp
                and not foreign_dhcp
                and (
                    current_row is None
                    or observed_at >= float(current_row["last_seen"])
                )
            )
            if becomes_current:
                self._connection.execute(
                    """
                    UPDATE device_addresses SET current = 0
                    WHERE device_id = ? AND ip <> ?
                    """,
                    (device_id, normalized_ip),
                )
                self._connection.execute(
                    """
                    UPDATE device_addresses SET current = 0
                    WHERE device_id <> ? AND ip = ?
                    """,
                    (device_id, normalized_ip),
                )
            self._connection.execute(
                """
                INSERT INTO device_addresses(
                    device_id, ip, first_seen, last_seen, current, source,
                    lease_expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id, ip) DO UPDATE SET
                    first_seen = min(first_seen, excluded.first_seen),
                    last_seen = max(last_seen, excluded.last_seen),
                    current = CASE WHEN excluded.current = 1 THEN 1 ELSE current END,
                    source = CASE
                        WHEN source = 'dhcp' AND excluded.source = 'packet'
                          AND (lease_expires_at IS NULL
                               OR lease_expires_at > excluded.last_seen)
                        THEN source
                        WHEN excluded.current = 1 THEN excluded.source ELSE source END,
                    lease_expires_at = CASE
                        WHEN source = 'dhcp' AND excluded.source = 'packet'
                          AND (lease_expires_at IS NULL
                               OR lease_expires_at > excluded.last_seen)
                        THEN lease_expires_at
                        WHEN excluded.current = 1 THEN excluded.lease_expires_at
                        ELSE lease_expires_at END
                """,
                (
                    device_id,
                    normalized_ip,
                    observed_at,
                    observed_at,
                    int(becomes_current),
                    source,
                    lease_expires_at,
                ),
            )
            self._connection.execute(
                """
                UPDATE devices SET first_seen = min(first_seen, ?),
                    last_seen = max(last_seen, ?) WHERE device_id = ?
                """,
                (observed_at, observed_at, device_id),
            )
            if normalized_mac:
                self._connection.execute(
                    """
                    INSERT INTO device_macs(mac, device_id, first_seen, last_seen)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(mac) DO UPDATE SET
                        first_seen = min(first_seen, excluded.first_seen),
                        last_seen = max(last_seen, excluded.last_seen)
                    """,
                    (normalized_mac, device_id, observed_at, observed_at),
                )
            identity = self._identity_from_row(
                self._connection.execute(
                    "SELECT * FROM devices WHERE device_id = ?", (device_id,)
                ).fetchone()
            )
            current = tuple(
                address.ip for address in identity.addresses if address.current
            )
            return IdentityObservationResult(identity, current != previous)

    def _find_or_create_device(
        self, mac: str | None, ip: str, observed_at: float
    ) -> int:
        if mac:
            row = self._connection.execute(
                "SELECT device_id FROM device_macs WHERE mac = ?", (mac,)
            ).fetchone()
            if row is not None:
                return int(row[0])
            # Upgrade a provisional address-only identity instead of duplicating it.
            row = self._connection.execute(
                """
                SELECT a.device_id FROM device_addresses a
                WHERE a.ip = ? AND a.current = 1 AND NOT EXISTS (
                    SELECT 1 FROM device_macs m WHERE m.device_id = a.device_id
                ) ORDER BY a.last_seen DESC LIMIT 1
                """,
                (ip,),
            ).fetchone()
            if row is not None:
                return int(row[0])
        else:
            row = self._connection.execute(
                """
                SELECT device_id FROM device_addresses
                WHERE ip = ? AND current = 1 ORDER BY last_seen DESC LIMIT 1
                """,
                (ip,),
            ).fetchone()
            if row is not None:
                return int(row[0])
        return self._create_device(f"mac:{mac}" if mac else f"ip:{ip}", observed_at)

    def _create_device(self, identity_key: str, observed_at: float) -> int:
        if self._device_count() >= self.device_capacity:
            self._prune_devices(observed_at)
        if self._device_count() >= self.device_capacity:
            self.capacity_rejections += 1
            raise IdentityCapacityError(
                f"identity device capacity {self.device_capacity} reached"
            )
        stable_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"dcnmc:{identity_key}"))
        cursor = self._connection.execute(
            "INSERT INTO devices(stable_id, first_seen, last_seen) VALUES (?, ?, ?)",
            (stable_id, observed_at, observed_at),
        )
        return int(cursor.lastrowid)

    def _device_count(self) -> int:
        (count,) = self._connection.execute("SELECT COUNT(*) FROM devices").fetchone()
        return int(count)

    def _protected_ids(self) -> frozenset[int] | None:
        """Resolve caller-protected device ids.

        ``None`` means the provider failed: protect everything (enforcement
        stays anchored) rather than risk pruning a policy-anchored device.
        """
        try:
            # Read desired policy on this connection. In an admission write
            # transaction a concurrent policy save cannot race this decision.
            tables = {
                row[0]
                for row in self._connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            protected = set()
            for table in ("blocked_logical_devices", "blocked_logical_destinations"):
                if table in tables:
                    protected.update(
                        row[0]
                        for row in self._connection.execute(
                            f"SELECT device_id FROM {table}"
                        )
                    )
            if "operator_rules" in tables:
                groups = set()
                for (body,) in self._connection.execute(
                    "SELECT body FROM operator_rules"
                ):
                    rule = json.loads(body)
                    if rule.get("device") is not None:
                        protected.add(rule["device"])
                    if rule.get("group"):
                        groups.add(rule["group"])
                if groups:
                    protected.update(
                        device
                        for device, group in self.groups().items()
                        if group in groups
                    )
            if self.protected_device_ids is not None:
                protected.update(self.protected_device_ids())
            return frozenset(protected)
        except Exception:  # noqa: BLE001 - fail safe: keep every device
            LOG.warning(
                "protected-device provider failed; identity pruning and "
                "packet-current expiry are suspended",
                exc_info=True,
            )
            return None

    def _prune_devices(self, observed_at: float) -> int:
        """Delete stale devices that hold no live address claim.

        A live claim is an active DHCP lease (including infinite leases) or a
        current address that the configured packet horizon has not retired.
        Devices anchored by desired policy (or whose protection is unknown)
        are never candidates, so pruning cannot move or drop an enforcement
        anchor.
        """
        protected = self._protected_ids()
        if protected is None:
            return 0
        rows = self._connection.execute(
            """
            SELECT d.device_id FROM devices d
            WHERE NOT EXISTS (
                SELECT 1 FROM device_addresses a
                WHERE a.device_id = d.device_id
                  AND (
                    (a.source = 'dhcp'
                     AND (a.lease_expires_at IS NULL
                          OR a.lease_expires_at > :now))
                    OR
                    (a.current = 1
                     AND NOT (a.source = 'dhcp'
                              AND a.lease_expires_at IS NOT NULL
                              AND a.lease_expires_at <= :now)
                     AND NOT (a.source = 'packet'
                              AND :horizon > 0
                              AND a.last_seen <= :now - :horizon))
                  )
            )
            AND NOT EXISTS (
                SELECT 1 FROM device_ipv6_addresses v
                WHERE v.device_id = d.device_id
                  AND (:horizon = 0 OR v.last_seen > :now - :horizon)
            )
            ORDER BY d.last_seen ASC
            """,
            {"now": observed_at, "horizon": self.packet_current_address_seconds},
        ).fetchall()
        pruned = 0
        for row in rows:
            if self._device_count() < self.device_capacity:
                break
            device_id = int(row["device_id"])
            if device_id in protected:
                continue
            for table in (
                "device_addresses",
                "device_hostnames",
                "device_ipv6_addresses",
                "device_groups",
                "device_macs",
            ):
                self._connection.execute(
                    f"DELETE FROM {table} WHERE device_id = ?", (device_id,)
                )
            self._connection.execute(
                "DELETE FROM device_identity_links WHERE smaller = ? OR larger = ?",
                (device_id, device_id),
            )
            self._connection.execute(
                "DELETE FROM devices WHERE device_id = ?", (device_id,)
            )
            pruned += 1
        self.pruned_devices_total += pruned
        return pruned

    def _identity_from_row(self, row: sqlite3.Row) -> DeviceIdentity:
        device_id = int(row["device_id"])
        mac_row = self._connection.execute(
            """
            SELECT mac FROM device_macs WHERE device_id = ?
            ORDER BY last_seen DESC LIMIT 1
            """,
            (device_id,),
        ).fetchone()
        address_rows = self._connection.execute(
            """
            SELECT ip, first_seen, last_seen, current, source, lease_expires_at
            FROM device_addresses WHERE device_id = ?
            ORDER BY current DESC, last_seen DESC, ip
            """,
            (device_id,),
        ).fetchall()
        hostname_rows = self._connection.execute(
            """
            SELECT hostname, first_seen, last_seen FROM device_hostnames
            WHERE device_id = ? ORDER BY last_seen DESC, hostname
            """,
            (device_id,),
        ).fetchall()
        addresses = tuple(
            AddressObservation(
                ip=str(item["ip"]),
                first_seen=float(item["first_seen"]),
                last_seen=float(item["last_seen"]),
                current=bool(item["current"]),
                source=str(item["source"]),
                lease_expires_at=(
                    None
                    if item["lease_expires_at"] is None
                    else float(item["lease_expires_at"])
                ),
            )
            for item in address_rows
        )
        return DeviceIdentity(
            device_id=device_id,
            stable_id=str(row["stable_id"]),
            mac=None if mac_row is None else str(mac_row[0]),
            first_seen=float(row["first_seen"]),
            last_seen=float(row["last_seen"]),
            alias=None if row["alias"] is None else str(row["alias"]),
            current_ip=next((item.ip for item in addresses if item.current), None),
            addresses=addresses,
            hostnames=tuple(
                HostnameObservation(
                    hostname=str(item["hostname"]),
                    first_seen=float(item["first_seen"]),
                    last_seen=float(item["last_seen"]),
                )
                for item in hostname_rows
            ),
            ipv6_addresses=tuple(
                str(item[0])
                for item in self._connection.execute(
                    """SELECT ip FROM device_ipv6_addresses WHERE device_id = ?
                   ORDER BY last_seen DESC, ip""",
                    (device_id,),
                )
            ),
        )

    def _validate_client_ip(self, value: str) -> str:
        try:
            address = ip_address(value)
        except ValueError as exc:
            raise ValueError("invalid client IPv4 address") from exc
        if (
            not isinstance(address, IPv4Address)
            or address not in self.internal_network
            or address in self.gateway_ips
            or address
            in {
                self.internal_network.network_address,
                self.internal_network.broadcast_address,
            }
        ):
            raise ValueError(f"address is not a client inside {self.internal_network}")
        return str(address)
