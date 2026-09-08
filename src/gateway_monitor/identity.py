"""Persistent device identity and dnsmasq lease observations.

MAC addresses are treated as strong local observations for the supported
Ethernet LAN, not as universally permanent identifiers.  Original IP evidence
is retained as temporal address history and may be associated with different
devices at different times.
"""

from __future__ import annotations

import logging
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path
from threading import RLock

LOG = logging.getLogger("dcnmc.identity")
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")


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
    ) -> None:
        self.path = Path(database_path)
        self.internal_network = internal_network
        self.gateway_ips = gateway_ips
        if str(database_path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            str(database_path), check_same_thread=False, isolation_level=None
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
                """
            )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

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
        with self._lock, self._connection:
            cursor = self._connection.execute(
                """
                UPDATE device_addresses
                SET current = 0
                WHERE current = 1 AND source = 'dhcp'
                  AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
                """,
                (timestamp,),
            )
            return max(0, cursor.rowcount)

    def devices(self, *, now: float | None = None) -> tuple[DeviceIdentity, ...]:
        timestamp = time.time() if now is None else now
        self.expire_leases(timestamp)
        with self._lock:
            ids = [
                int(row[0])
                for row in self._connection.execute(
                    "SELECT device_id FROM devices ORDER BY last_seen DESC, device_id"
                ).fetchall()
            ]
        return tuple(self.device(device_id, now=timestamp) for device_id in ids)

    def device(
        self, identifier: int | str, *, now: float | None = None
    ) -> DeviceIdentity:
        timestamp = time.time() if now is None else now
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
            becomes_current = not protected_dhcp and (
                current_row is None or observed_at >= float(current_row["last_seen"])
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
        identity_key = f"mac:{mac}" if mac else f"ip:{ip}"
        stable_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"dcnmc:{identity_key}"))
        cursor = self._connection.execute(
            "INSERT INTO devices(stable_id, first_seen, last_seen) VALUES (?, ?, ?)",
            (stable_id, observed_at, observed_at),
        )
        return int(cursor.lastrowid)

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
