"""Device attribution, directional accounting, and bidirectional flow state."""

from __future__ import annotations

import sqlite3
import time
from collections import Counter, OrderedDict, defaultdict, deque
from collections.abc import Callable, Iterable
from contextlib import nullcontext
from dataclasses import asdict, dataclass, field, replace
from ipaddress import IPv4Address, IPv6Address, ip_address
from threading import RLock
from typing import Any, Literal

from .analytics import AnalyticsStore
from .classification import Classification, Classifier, DisabledClassifier
from .config import MonitorConfig
from .database import database_busy
from .history import HistoryStore
from .identity import (
    AddressObservation,
    DeviceIdentity,
    IdentityCapacityError,
    IdentityStore,
    LeaseIngestResult,
    normalize_mac,
)
from .packet import NormalizedPacket

Direction = Literal["upload", "download"]

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
IDENTITY_TOUCH_LIMIT = 256
TCP_ACK = 0x10


@dataclass(frozen=True, slots=True)
class AttributedPacket:
    packet: NormalizedPacket
    device_ip: str
    device_mac: str | None
    remote_ip: str
    device_port: int | None
    remote_port: int | None
    direction: Direction


@dataclass(frozen=True, slots=True)
class FlowKey:
    protocol: str
    device_id: int
    device_ip: str
    device_port: int
    remote_ip: str
    remote_port: int


@dataclass(slots=True)
class FlowState:
    flow_id: int
    key: FlowKey
    first_seen: float
    last_seen: float
    upload_packets: int = 0
    download_packets: int = 0
    upload_bytes: int = 0
    download_bytes: int = 0
    syn_from_device: bool = False
    syn_from_remote: bool = False
    initial_syn_sequence_from_device: int | None = None
    initial_syn_sequence_from_remote: int | None = None
    fin_from_device: bool = False
    fin_from_remote: bool = False
    reset_seen: bool = False
    completion: str | None = None
    classification: Classification = Classification()
    dns_name: str | None = None
    dns_observed_at: float | None = None

    @property
    def status(self) -> str:
        if self.completion is not None:
            return self.completion
        if self.key.protocol == "UDP":
            return "active"
        if self.reset_seen:
            return "reset"
        if self.fin_from_device or self.fin_from_remote:
            return "closing"
        if self.syn_from_device and self.syn_from_remote:
            return "established"
        if self.syn_from_device or self.syn_from_remote:
            return "establishing"
        return "observed"


@dataclass(slots=True)
class DestinationState:
    packets: int = 0
    ip_bytes: int = 0
    last_seen: float = 0.0


@dataclass(slots=True)
class DnsState:
    name: str
    last_seen: float


@dataclass(slots=True)
class RateBucket:
    last_timestamp: float
    upload_bytes: int = 0
    download_bytes: int = 0


@dataclass(slots=True)
class DeviceState:
    last_packet_at: float | None = field(default=None, init=False)
    device_id: int
    stable_id: str
    ip: str
    first_seen: float
    last_seen: float
    mac: str | None = None
    current_ip: str | None = None
    addresses: tuple[AddressObservation, ...] = ()
    dhcp_hostname: str | None = None
    observed_hostnames: tuple[str, ...] = ()
    alias: str | None = None
    upload_packets: int = 0
    download_packets: int = 0
    upload_bytes: int = 0
    download_bytes: int = 0
    protocol_packets: Counter[str] = field(default_factory=Counter)
    destinations: dict[str, DestinationState] = field(default_factory=dict)
    dns_by_address: dict[str, DnsState] = field(default_factory=dict)
    rate_buckets: dict[int, RateBucket] = field(default_factory=dict)
    ipv6_addresses: tuple[str, ...] = ()
    ipv6_upload_bytes: int = 0
    ipv6_download_bytes: int = 0
    ipv6_upload_packets: int = 0
    ipv6_download_packets: int = 0


@dataclass(slots=True)
class IdentityTouch:
    device: DeviceState
    lease_expires_at: float | None
    pending_at: float | None = None


@dataclass(frozen=True, slots=True)
class FlowSnapshot:
    flow_id: int
    device_id: int
    protocol: str
    device_ip: str
    device_port: int
    remote_ip: str
    remote_port: int
    first_seen: float
    last_seen: float
    duration_seconds: float
    upload_packets: int
    download_packets: int
    upload_bytes: int
    download_bytes: int
    status: str
    dns_name: str | None
    active: bool
    classification: Classification = Classification()
    dns_observed_at: float | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class DestinationSnapshot:
    address: str
    packets: int
    ip_bytes: int
    last_seen: float
    dns_name: str | None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class DeviceSnapshot:
    device_id: int
    stable_id: str
    ip: str
    mac: str | None
    current_ip: str | None
    previous_ips: tuple[str, ...]
    address_history: tuple[AddressObservation, ...]
    dhcp_hostname: str | None
    observed_hostnames: tuple[str, ...]
    display_name: str
    first_seen: float
    last_seen: float
    upload_packets: int
    download_packets: int
    upload_bytes: int
    download_bytes: int
    upload_bytes_per_second: float
    download_bytes_per_second: float
    active_flow_count: int
    protocol_packets: dict[str, int]
    destinations: tuple[DestinationSnapshot, ...]
    active_flows: tuple[FlowSnapshot, ...]
    recent_flows: tuple[FlowSnapshot, ...]
    ipv6_addresses: tuple[str, ...] = ()
    ipv6_upload_bytes: int = 0
    ipv6_download_bytes: int = 0

    def as_dict(self) -> dict[str, Any]:
        value = asdict(self)
        return value


@dataclass(frozen=True, slots=True)
class NetworkSnapshot:
    generated_at: float
    total_upload_bytes: int
    total_download_bytes: int
    total_upload_bytes_per_second: float
    total_download_bytes_per_second: float
    active_flow_count: int
    devices: tuple[DeviceSnapshot, ...]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def attribute_packet(
    packet: NormalizedPacket, config: MonitorConfig
) -> AttributedPacket | None:
    """Orient a packet around exactly one non-gateway LAN client.

    Traffic with two client endpoints is deliberately ignored: same-subnet
    traffic normally does not traverse the router, and choosing one side would
    make device ownership ambiguous. Traffic between a client and a configured
    gateway address is observable and attributed to that client.
    """

    try:
        src = ip_address(packet.src_ip)
        dst = ip_address(packet.dst_ip)
    except ValueError:
        return None
    if isinstance(src, IPv4Address) and isinstance(dst, IPv4Address):
        network = config.internal_network
        excluded = {
            network.network_address,
            network.broadcast_address,
            *config.gateway_ips,
        }
    elif (
        isinstance(src, IPv6Address)
        and isinstance(dst, IPv6Address)
        and config.ipv6_network is not None
        and packet.ip_version == 6
        and not any(
            end.is_link_local
            or end.is_multicast
            or end.is_unspecified
            or end.is_loopback
            for end in (src, dst)
        )
    ):
        network = config.ipv6_network
        excluded = {network.network_address, *config.ipv6_gateway_ips}
    else:
        return None
    src_is_client = src in network and src not in excluded
    dst_is_client = dst in network and dst not in excluded
    if src_is_client == dst_is_client:
        return None
    mac = packet.src_mac if src_is_client else packet.dst_mac
    if packet.ip_version == 6:
        try:
            mac = normalize_mac(mac or "")
        except ValueError:
            return None

    if src_is_client:
        return AttributedPacket(
            packet=packet,
            device_ip=str(src),
            device_mac=mac,
            remote_ip=str(dst),
            device_port=packet.src_port,
            remote_port=packet.dst_port,
            direction="upload",
        )
    return AttributedPacket(
        packet=packet,
        device_ip=str(dst),
        device_mac=mac,
        remote_ip=str(src),
        device_port=packet.dst_port,
        remote_port=packet.src_port,
        direction="download",
    )


class TrafficTracker:
    """Thread-safe live device and flow state."""

    def __init__(
        self,
        config: MonitorConfig,
        identity_store: IdentityStore | None = None,
        *,
        identity_changed: Callable[[], None] | None = None,
        classifier: Classifier | None = None,
        history: HistoryStore | None = None,
        analytics: AnalyticsStore | None = None,
        coalesce_identity_updates: bool = False,
    ) -> None:
        self.config = config
        self.classifier = classifier or DisabledClassifier()
        self.classification_enabled = self.classifier.status()["enabled"]
        self.history = history
        self.analytics = analytics
        self.classifier_error: str | None = None
        self._lock = RLock()
        self._closed = False
        self.identity_store = identity_store or IdentityStore(
            ":memory:",
            internal_network=config.internal_network,
            gateway_ips=config.gateway_ips,
            device_capacity=config.device_capacity,
            packet_current_address_seconds=config.packet_current_address_seconds,
        )
        self._owns_identity_store = identity_store is None
        self._identity_changed = identity_changed
        self._coalesce_identity_updates = coalesce_identity_updates
        self._identity_touches: dict[tuple[str, str], IdentityTouch] = {}
        self.identity_capacity_skips = 0
        self._identity_write_deferrals = 0
        self._identity_unaccounted_packets = 0
        self._identity_unaccounted_bytes = 0
        self._pruned_upload_bytes = 0
        self._pruned_download_bytes = 0
        self._seen_identity_prunes = self.identity_store.pruned_devices_total
        # _devices retains the v1 IP lookup surface; _device_states is the
        # authoritative one-row-per-logical-device collection.
        self._devices: dict[str, DeviceState] = {}
        self._device_states: dict[int, DeviceState] = {}
        self._active_flows: OrderedDict[FlowKey, FlowState] = OrderedDict()
        self._groups = self.identity_store.groups()
        self.evicted_flows = 0
        self._recent_flows: deque[FlowState] = deque(maxlen=config.recent_flow_limit)
        self._next_flow_id = 1
        self._last_packet_timestamp: float | None = None
        self.packets_ignored = 0
        for identity in self.identity_store.devices():
            self._sync_identity(identity)

    @property
    def last_packet_timestamp(self) -> float | None:
        with self._lock:
            return self._last_packet_timestamp

    def process(
        self,
        packet: NormalizedPacket,
        *,
        event_time_mode: bool = False,
        l3_bytes: bytes | Callable[[], bytes] = b"",
    ) -> AttributedPacket | None:
        with self._lock:
            if self._closed:
                return None
            timestamp_moved_backward = (
                self._last_packet_timestamp is not None
                and packet.timestamp < self._last_packet_timestamp
            )
            if timestamp_moved_backward and event_time_mode:
                # Deterministic replay cannot let a late event move logical
                # time backward or resurrect state that already expired.
                self.packets_ignored += 1
                return None
            if timestamp_moved_backward:
                # Live capture must not lose traffic when a host or capture
                # timestamp regresses. Process it at the current logical time
                # so rates, flow ages, and expiry remain monotonic.
                assert self._last_packet_timestamp is not None
                packet = replace(packet, timestamp=self._last_packet_timestamp)
            else:
                self._last_packet_timestamp = packet.timestamp
            if event_time_mode:
                self._expire_locked(packet.timestamp)
            attributed = attribute_packet(packet, self.config)
            try:
                if attributed is None:
                    if (
                        packet.ipv6_neighbor_source
                        and self.config.ipv6_network is not None
                    ):
                        self._remember_ipv6_neighbor(packet)
                    self.packets_ignored += 1
                    return None
                device, address_changed = self._observe_packet_device(attributed)
            except IdentityCapacityError:
                # The bounded identity store cannot accept another logical
                # device right now (only possible when every existing device
                # is protected or holds a live claim). The frame remains real
                # traffic; identity growth is deliberately refused.
                self.identity_capacity_skips += 1
                return None
            except sqlite3.OperationalError as exc:
                if not self._coalesce_identity_updates or not database_busy(exc):
                    raise
                self._identity_write_deferrals += 1
                if attributed is not None:
                    # A new/conflicting MAC/IP needs authoritative admission.
                    # Never charge it to a previous owner while SQLite is busy.
                    self._identity_unaccounted_packets += 1
                    self._identity_unaccounted_bytes += packet.ip_bytes
                return None
            device.last_packet_at = packet.timestamp
            self._update_device(device, attributed)
            if self.analytics is not None:
                self.analytics.observe(
                    packet.timestamp,
                    device.device_id,
                    f"IPv6 {packet.protocol}"
                    if packet.ip_version == 6
                    else packet.protocol,
                    attributed.direction,
                    packet.ip_bytes,
                    () if timestamp_moved_backward else packet.dns_answers,
                )
            # A live packet with a regressed source timestamp is still counted,
            # but its optional DNS answer must not replace newer context.
            if not timestamp_moved_backward:
                self._update_dns(device, attributed)
            self._update_flow(device, attributed, l3_bytes)
            if address_changed and self._identity_changed:
                self._identity_changed()
        return attributed

    def _remember_ipv6_neighbor(self, packet: NormalizedPacket) -> None:
        network = self.config.ipv6_network
        assert network is not None
        try:
            address = IPv6Address(packet.src_ip)
            mac = normalize_mac(packet.src_mac or "")
        except ValueError:
            return
        if address not in network or address in self.config.ipv6_gateway_ips:
            return
        self._observe_packet_device(
            AttributedPacket(
                packet,
                str(address),
                mac,
                packet.dst_ip,
                None,
                None,
                "upload",
            )
        )

    def _observe_packet_device(
        self, attributed: AttributedPacket
    ) -> tuple[DeviceState, bool]:
        timestamp = attributed.packet.timestamp
        mac, ip = attributed.device_mac, attributed.device_ip
        if self._coalesce_identity_updates and mac is not None:
            touch = self._identity_touches.get((mac, ip))
            if touch is not None and (
                touch.lease_expires_at is None or timestamp < touch.lease_expires_at
            ):
                touch.pending_at = timestamp
                return touch.device, False
        with (
            self.identity_store.without_busy_wait()
            if self._coalesce_identity_updates
            else nullcontext()
        ):
            return self._admit_packet_device(attributed)

    def _admit_packet_device(
        self, attributed: AttributedPacket
    ) -> tuple[DeviceState, bool]:
        timestamp = attributed.packet.timestamp
        mac, ip = attributed.device_mac, attributed.device_ip
        if (
            mac is None
            or len(self._identity_touches) >= IDENTITY_TOUCH_LIMIT
            or any(
                mac == known_mac or (":" not in ip and ip == known_ip)
                for known_mac, known_ip in self._identity_touches
            )
        ):
            self._flush_identity_touches(invalidate=True)
        if attributed.packet.ip_version == 6:
            assert mac is not None
            device = self._sync_identity(
                self.identity_store.observe_ipv6_packet(mac, ip, timestamp)
            )
            if self.identity_store.pruned_devices_total != self._seen_identity_prunes:
                self._refresh_device_states(timestamp)
            if self._coalesce_identity_updates:
                self._identity_touches[(mac, ip)] = IdentityTouch(device, None)
            return device, False
        result = self.identity_store.observe_packet(mac, ip, timestamp)
        known_device = self._device_states.get(result.identity.device_id)
        mac_changed = (
            known_device is not None and known_device.mac != result.identity.mac
        )
        if (
            result.current_address_changed
            or self.identity_store.pruned_devices_total != self._seen_identity_prunes
        ):
            self._refresh_device_states(timestamp)
            device = self._device_states[result.identity.device_id]
        else:
            device = self._sync_identity(result.identity)
        if (
            self._coalesce_identity_updates
            and mac is not None
            and mac == result.identity.mac
            and ip == result.identity.current_ip
        ):
            address = next(item for item in result.identity.addresses if item.current)
            self._identity_touches[(mac, ip)] = IdentityTouch(
                device, address.lease_expires_at
            )
        return device, result.current_address_changed or mac_changed

    def _flush_identity_touches(self, *, invalidate: bool = False) -> None:
        # Only repeat observations of the current MAC/IP can be deferred.
        # Flush before leases, conflicting address evidence and shutdown.
        self.identity_store.touch_observations(
            [
                (touch.device.device_id, mac, ip, touch.pending_at)
                for (mac, ip), touch in self._identity_touches.items()
                if touch.pending_at is not None
            ]
        )
        if invalidate:
            self._identity_touches.clear()
        else:
            for touch in self._identity_touches.values():
                touch.pending_at = None

    def _refresh_device_states(self, now: float, *, expire: bool = False) -> None:
        identities = self.identity_store.devices(now=now, expire=expire)
        known = {identity.device_id for identity in identities}
        removed = self._device_states.keys() - known
        if removed:
            for key in tuple(self._active_flows):
                if key.device_id in removed:
                    self._finalize(key, "identity_pruned")
            for device_id in removed:
                device = self._device_states.pop(device_id)
                self._pruned_upload_bytes += device.upload_bytes
                self._pruned_download_bytes += device.download_bytes
                self._groups.pop(device_id, None)
        self._seen_identity_prunes = self.identity_store.pruned_devices_total
        self._devices.clear()
        for identity in identities:
            self._sync_identity(identity)
        for key, touch in tuple(self._identity_touches.items()):
            mac, ip = key
            if (
                touch.device.device_id not in known
                or touch.device.mac != mac
                or (
                    ip not in touch.device.ipv6_addresses
                    if ":" in ip
                    else touch.device.current_ip != ip
                )
            ):
                del self._identity_touches[key]

    def ingest_dnsmasq_text(
        self, text: str, *, now: float | None = None, wait_for_db: bool = True
    ) -> LeaseIngestResult:
        timestamp = time.time() if now is None else now
        with (
            self._lock,
            nullcontext() if wait_for_db else self.identity_store.without_busy_wait(),
        ):
            self._flush_identity_touches(invalidate=True)
            result = self.identity_store.ingest_dnsmasq_text(text, now=timestamp)
            self._refresh_device_states(timestamp)
            if result.current_address_changes and self._identity_changed:
                self._identity_changed()
            return result

    def refresh_identities(self, *, now: float | None = None) -> int:
        timestamp = time.time() if now is None else now
        with self._lock, self.identity_store.without_busy_wait():
            try:
                self._flush_identity_touches()
            except sqlite3.OperationalError as exc:
                if not database_busy(exc):
                    raise
                self._identity_write_deferrals += 1
                return 0
            changes = self.identity_store.expire_leases(timestamp)
            if (
                changes
                or self._seen_identity_prunes
                != self.identity_store.pruned_devices_total
            ):
                self._refresh_device_states(timestamp)
            if changes and self._identity_changed:
                self._identity_changed()
            return changes

    def expire(self, now: float | None = None) -> int:
        timestamp = time.time() if now is None else now
        with self._lock:
            if any(
                touch.pending_at is not None
                for touch in self._identity_touches.values()
            ):
                try:
                    with self.identity_store.without_busy_wait():
                        self._flush_identity_touches()
                except sqlite3.OperationalError as exc:
                    if not database_busy(exc):
                        raise
                    self._identity_write_deferrals += 1
                    # Keep uncommitted timestamps for the next poll.
            return self._expire_locked(timestamp)

    def _expire_locked(self, timestamp: float) -> int:
        expired: list[tuple[FlowKey, str]] = []
        for key, flow in self._active_flows.items():
            idle = max(0.0, timestamp - flow.last_seen)
            if key.protocol == "UDP" and idle >= self.config.udp_idle_timeout_seconds:
                expired.append((key, "expired"))
            elif key.protocol == "TCP":
                timeout = (
                    self.config.tcp_closing_timeout_seconds
                    if flow.fin_from_device or flow.fin_from_remote
                    else self.config.tcp_idle_timeout_seconds
                )
                if idle >= timeout:
                    expired.append((key, "expired"))
        for key, completion in expired:
            self._finalize(key, completion)
        for device in self._device_states.values():
            self._prune_rate_events(device, timestamp)
            self._prune_dns(device, timestamp)
        if self.history:
            self.history.prune(timestamp)
        return len(expired)

    def network_snapshot(self, now: float | None = None) -> NetworkSnapshot:
        timestamp = time.time() if now is None else now
        with self._lock:
            self._refresh_device_states(
                timestamp, expire=not self._coalesce_identity_updates
            )
            # Group once instead of rescanning every flow for every device.
            active_by_device: dict[int, list[FlowState]] = defaultdict(list)
            for flow in self._active_flows.values():
                active_by_device[flow.key.device_id].append(flow)
            recent_by_device: dict[int, list[FlowState]] = defaultdict(list)
            for flow in self._recent_flows:
                recent_by_device[flow.key.device_id].append(flow)
            devices = tuple(
                self._device_snapshot(
                    device,
                    timestamp,
                    active_flows=active_by_device.get(device.device_id, ()),
                    recent_flows=recent_by_device.get(device.device_id, ()),
                )
                for device in sorted(
                    self._device_states.values(),
                    key=lambda item: (item.current_ip is None, item.ip),
                )
            )
            total_upload = self._pruned_upload_bytes + sum(
                item.upload_bytes for item in devices
            )
            total_download = self._pruned_download_bytes + sum(
                item.download_bytes for item in devices
            )
        return NetworkSnapshot(
            generated_at=timestamp,
            total_upload_bytes=total_upload,
            total_download_bytes=total_download,
            total_upload_bytes_per_second=sum(
                device.upload_bytes_per_second for device in devices
            ),
            total_download_bytes_per_second=sum(
                device.download_bytes_per_second for device in devices
            ),
            active_flow_count=sum(device.active_flow_count for device in devices),
            devices=devices,
        )

    def set_device_profile(self, device_id: int, alias: str, group: str) -> None:
        with self._lock:
            self.identity_store.set_profile(device_id, alias, group)
            self._sync_identity(self.identity_store.device(device_id))
            if group.strip():
                self._groups[device_id] = group.strip()
            else:
                self._groups.pop(device_id, None)

    def device_group(self, device_id: int) -> str:
        with self._lock:
            return self._groups.get(device_id, "")

    def live_summary(
        self, now: float, device_id: int | None = None, *, network_view: bool = False
    ) -> dict[str, Any]:
        """Collect a small polling snapshot without building per-flow detail rows."""
        with self._lock:
            counts: Counter[int] = Counter()
            applications: Counter[tuple[str, str]] = Counter()
            by_device: defaultdict[int, Counter[tuple[str, str]]] = defaultdict(Counter)
            for flow in self._active_flows.values():
                counts[flow.key.device_id] += 1
                if device_id is None or flow.key.device_id == device_id:
                    c = flow.classification
                    key = (
                        flow.key.protocol,
                        c.application_protocol or c.master_protocol or "Unclassified",
                    )
                    applications[key] += flow.upload_bytes + flow.download_bytes
                    if network_view:
                        by_device[flow.key.device_id][key] += (
                            flow.upload_bytes + flow.download_bytes
                        )
            rows = []
            targets: Counter[str] = Counter()
            for item in self._device_states.values():
                if device_id is not None and item.device_id != device_id:
                    continue
                self._prune_rate_events(item, now)
                up = sum(b.upload_bytes for b in item.rate_buckets.values())
                down = sum(b.download_bytes for b in item.rate_buckets.values())
                last_packet = item.last_packet_at
                if last_packet is None:
                    state = "historical" if item.current_ip is None else "inactive"
                elif now - last_packet <= 30:
                    state = "active"
                elif now - last_packet <= 300:
                    state = "recent"
                else:
                    state = "inactive"
                for address, details in item.destinations.items():
                    targets[address] += details.ip_bytes
                mac = item.mac
                rows.append(
                    {
                        "id": item.device_id,
                        "name": item.alias
                        or item.dhcp_hostname
                        or mac
                        or item.current_ip
                        or item.stable_id,
                        "ip": item.current_ip,
                        "mac": mac,
                        "mac_type": (
                            "local/private"
                            if mac and int(mac[:2], 16) & 2
                            else "global"
                            if mac
                            else "unknown"
                        ),
                        "hostname": item.dhcp_hostname,
                        "group": self._groups.get(item.device_id, ""),
                        "state": state,
                        "first_seen": item.first_seen,
                        "last_seen": item.last_seen,
                        "upload": up / self.config.rate_window_seconds,
                        "download": down / self.config.rate_window_seconds,
                        "upload_bytes": item.upload_bytes,
                        "download_bytes": item.download_bytes,
                        "ipv6_addresses": item.ipv6_addresses,
                        "ipv6_upload_bytes": item.ipv6_upload_bytes,
                        "ipv6_download_bytes": item.ipv6_download_bytes,
                        "ipv6_upload_packets": item.ipv6_upload_packets,
                        "ipv6_download_packets": item.ipv6_download_packets,
                        "flows": counts[item.device_id],
                    }
                )
                if network_view:
                    rows[-1]["applications"] = [
                        [proto, name, value]
                        for (proto, name), value in by_device[
                            item.device_id
                        ].most_common(3)
                    ]
            return {
                "devices": rows,
                "upload": sum(r["upload"] for r in rows),
                "download": sum(r["download"] for r in rows),
                "flows": len(self._active_flows)
                if device_id is None
                else counts[device_id],
                "destinations": targets.most_common(10),
                "applications": [
                    [proto, name, n]
                    for (proto, name), n in applications.most_common(12)
                ],
            }

    def device_snapshot(
        self, device_identifier: str | int, now: float | None = None
    ) -> DeviceSnapshot | None:
        timestamp = time.time() if now is None else now
        with self._lock:
            self._refresh_device_states(
                timestamp, expire=not self._coalesce_identity_updates
            )
            device = self._lookup_device(device_identifier)
            return self._device_snapshot(device, timestamp) if device else None

    def flow_snapshot(
        self, device_identifier: str | int, flow_id: int, now: float | None = None
    ) -> FlowSnapshot | None:
        timestamp = time.time() if now is None else now
        with self._lock:
            device = self._lookup_device(device_identifier)
            if device is None:
                return None
            for flow in self._active_flows.values():
                if flow.flow_id == flow_id and flow.key.device_id == device.device_id:
                    return self._flow_snapshot(flow, device, timestamp, active=True)
            for flow in self._recent_flows:
                if flow.flow_id == flow_id and flow.key.device_id == device.device_id:
                    return self._flow_snapshot(flow, device, timestamp, active=False)
        return None

    def _lookup_device(self, identifier: str | int) -> DeviceState | None:
        if isinstance(identifier, int) or str(identifier).isdigit():
            return self._device_states.get(int(identifier))
        value = str(identifier)
        device = self._devices.get(value)
        if device is not None:
            return device
        return next(
            (item for item in self._device_states.values() if item.stable_id == value),
            None,
        )

    def _sync_identity(self, identity: DeviceIdentity) -> DeviceState:
        state = self._device_states.get(identity.device_id)
        fallback_ip = identity.current_ip or (
            identity.addresses[0].ip if identity.addresses else "unassigned"
        )
        if state is None:
            state = DeviceState(
                device_id=identity.device_id,
                stable_id=identity.stable_id,
                ip=fallback_ip,
                first_seen=identity.first_seen,
                last_seen=identity.last_seen,
            )
            self._device_states[identity.device_id] = state
        state.ip = fallback_ip
        state.first_seen = min(state.first_seen, identity.first_seen)
        state.last_seen = max(state.last_seen, identity.last_seen)
        state.mac = identity.mac
        state.current_ip = identity.current_ip
        state.addresses = identity.addresses
        state.ipv6_addresses = identity.ipv6_addresses
        state.dhcp_hostname = identity.dhcp_hostname
        state.observed_hostnames = tuple(item.hostname for item in identity.hostnames)
        state.alias = identity.alias
        if identity.current_ip is not None:
            self._devices[identity.current_ip] = state
        return state

    def _update_device(self, device: DeviceState, attributed: AttributedPacket) -> None:
        packet = attributed.packet
        device.last_seen = max(device.last_seen, packet.timestamp)
        if attributed.device_mac:
            device.mac = attributed.device_mac
        if attributed.direction == "upload":
            device.upload_packets += 1
            device.upload_bytes += packet.ip_bytes
            if packet.ip_version == 6:
                device.ipv6_upload_packets += 1
                device.ipv6_upload_bytes += packet.ip_bytes
        else:
            device.download_packets += 1
            device.download_bytes += packet.ip_bytes
            if packet.ip_version == 6:
                device.ipv6_download_packets += 1
                device.ipv6_download_bytes += packet.ip_bytes
        device.protocol_packets[packet.protocol] += 1
        bucket = device.rate_buckets.setdefault(
            int(packet.timestamp), RateBucket(last_timestamp=packet.timestamp)
        )
        bucket.last_timestamp = max(bucket.last_timestamp, packet.timestamp)
        if attributed.direction == "upload":
            bucket.upload_bytes += packet.ip_bytes
        else:
            bucket.download_bytes += packet.ip_bytes

        destination = device.destinations.get(attributed.remote_ip)
        if destination is None:
            if len(device.destinations) >= self.config.destination_limit:
                oldest = min(
                    device.destinations,
                    key=lambda address: device.destinations[address].last_seen,
                )
                del device.destinations[oldest]
            destination = DestinationState()
            device.destinations[attributed.remote_ip] = destination
        destination.packets += 1
        destination.ip_bytes += packet.ip_bytes
        destination.last_seen = max(destination.last_seen, packet.timestamp)

    def _update_dns(self, device: DeviceState, attributed: AttributedPacket) -> None:
        if attributed.direction != "download":
            return
        for answer in attributed.packet.dns_answers:
            try:
                address = ip_address(answer.address)
            except ValueError:
                continue
            if isinstance(address, IPv4Address) or self.config.ipv6_network is not None:
                normalized = str(address)
                if (
                    normalized not in device.dns_by_address
                    and len(device.dns_by_address) >= self.config.destination_limit
                ):
                    oldest = min(
                        device.dns_by_address,
                        key=lambda item: device.dns_by_address[item].last_seen,
                    )
                    del device.dns_by_address[oldest]
                device.dns_by_address[normalized] = DnsState(
                    name=answer.name, last_seen=attributed.packet.timestamp
                )

    def _update_flow(
        self,
        device: DeviceState,
        attributed: AttributedPacket,
        l3_bytes: bytes | Callable[[], bytes],
    ) -> None:
        packet = attributed.packet
        if (
            packet.protocol not in {"TCP", "UDP"}
            or attributed.device_port is None
            or attributed.remote_port is None
        ):
            return
        key = FlowKey(
            protocol=packet.protocol,
            device_id=device.device_id,
            device_ip=attributed.device_ip,
            device_port=attributed.device_port,
            remote_ip=attributed.remote_ip,
            remote_port=attributed.remote_port,
        )
        flow = self._active_flows.get(key)
        new_tcp_syn = (
            packet.protocol == "TCP"
            and packet.tcp_flags & TCP_SYN
            and not packet.tcp_flags & TCP_ACK
        )
        # A bare SYN from either endpoint starts a new generation once the prior
        # generation progressed beyond an unanswered/simultaneous-open SYN.
        # Repeated unanswered SYNs remain in one flow so retransmission does not
        # inflate connection counts.
        if (
            flow is not None
            and new_tcp_syn
            and not self._syn_is_compatible_with_active(
                flow, attributed.direction, packet.tcp_sequence
            )
        ):
            self._finalize(key, "replaced")
            flow = None
        if flow is None and packet.protocol == "TCP" and not new_tcp_syn:
            completed = self._recent_completed_flow(key, packet.timestamp)
            if completed is not None:
                self._count_flow_packet(completed, attributed)
                self._persist(completed)
                return
        if flow is None:
            if len(self._active_flows) >= self.config.max_active_flows:
                self._finalize(next(iter(self._active_flows)), "capacity")
                self.evicted_flows += 1
            flow = FlowState(
                flow_id=self._next_flow_id,
                key=key,
                first_seen=packet.timestamp,
                last_seen=packet.timestamp,
            )
            if packet.ip_version == 6:
                flow.classification = Classification(
                    finalized=True, finalization_reason="ipv6_unsupported"
                )
            self._next_flow_id += 1
            self._active_flows[key] = flow
            if (
                self.analytics is not None
                and attributed.direction == "upload"
                and (packet.protocol == "UDP" or new_tcp_syn)
            ):
                self.analytics.new_connection(
                    packet.timestamp,
                    device.device_id,
                    key.remote_ip,
                    key.remote_port,
                    bool(new_tcp_syn),
                )
        else:
            self._active_flows.move_to_end(key)

        self._count_flow_packet(flow, attributed)
        dns = device.dns_by_address.get(key.remote_ip)
        if dns and packet.timestamp - dns.last_seen <= self.config.dns_context_seconds:
            flow.dns_name, flow.dns_observed_at = dns.name, dns.last_seen
        if not flow.classification.finalized:
            try:
                flow.classification = self.classifier.observe(
                    flow.flow_id,
                    l3_bytes() if callable(l3_bytes) else l3_bytes,
                    packet.timestamp,
                )
            except Exception as exc:  # noqa: BLE001
                # Backend bugs must not discard already counted traffic or payload-log.
                self.classifier_error = type(exc).__name__
                self._finish_classification(flow, "classifier_error")
                flow.classification = replace(
                    flow.classification, state="error", finalized=True
                )

        if packet.protocol == "TCP":
            if packet.tcp_flags & TCP_SYN:
                if attributed.direction == "upload":
                    flow.syn_from_device = True
                    if new_tcp_syn and flow.initial_syn_sequence_from_device is None:
                        flow.initial_syn_sequence_from_device = packet.tcp_sequence
                else:
                    flow.syn_from_remote = True
                    if new_tcp_syn and flow.initial_syn_sequence_from_remote is None:
                        flow.initial_syn_sequence_from_remote = packet.tcp_sequence
            if packet.tcp_flags & TCP_FIN:
                if attributed.direction == "upload":
                    flow.fin_from_device = True
                else:
                    flow.fin_from_remote = True
            if packet.tcp_flags & TCP_RST:
                flow.reset_seen = True
                self._finalize(key, "reset")
            elif flow.fin_from_device and flow.fin_from_remote:
                self._finalize(key, "closed")

    @staticmethod
    def _syn_is_compatible_with_active(
        flow: FlowState, direction: Direction, sequence: int | None
    ) -> bool:
        if flow.fin_from_device or flow.fin_from_remote or flow.reset_seen:
            return False
        same_side_sequence = (
            flow.initial_syn_sequence_from_device
            if direction == "upload"
            else flow.initial_syn_sequence_from_remote
        )
        other_side_sequence = (
            flow.initial_syn_sequence_from_remote
            if direction == "upload"
            else flow.initial_syn_sequence_from_device
        )
        if same_side_sequence is not None:
            # The same initial sequence is a retransmission even if the SYN-ACK
            # has already been observed. A different sequence is incompatible
            # with this still-active generation.
            return sequence is not None and sequence == same_side_sequence
        if other_side_sequence is None:
            # A capture that began midstream has no compatible initiating SYN.
            return False
        # A first bare SYN from the opposite side is compatible only before the
        # observed handshake progressed; this conservatively permits a
        # simultaneous open without merging a later reverse-initiated connect.
        return not (flow.syn_from_device and flow.syn_from_remote)

    def _count_flow_packet(self, flow: FlowState, attributed: AttributedPacket) -> None:
        packet = attributed.packet
        flow.last_seen = max(flow.last_seen, packet.timestamp)
        if attributed.direction == "upload":
            flow.upload_packets += 1
            flow.upload_bytes += packet.ip_bytes
        else:
            flow.download_packets += 1
            flow.download_bytes += packet.ip_bytes

    def _recent_completed_flow(
        self, key: FlowKey, packet_timestamp: float
    ) -> FlowState | None:
        for flow in self._recent_flows:
            if (
                flow.key == key
                and flow.completion in {"closed", "reset"}
                and max(0.0, packet_timestamp - flow.last_seen)
                <= self.config.tcp_closing_timeout_seconds
            ):
                return flow
        return None

    def _finalize(self, key: FlowKey, completion: str) -> None:
        flow = self._active_flows.pop(key, None)
        if flow is None:
            return
        flow.completion = completion
        if (
            self.analytics is not None
            and completion == "closed"
            and key.protocol == "TCP"
            and flow.initial_syn_sequence_from_device is not None
            and flow.syn_from_remote
        ):
            peer = ip_address(key.remote_ip)
            if (
                peer not in self.config.gateway_ips
                and peer not in self.config.ipv6_gateway_ips
            ):
                self.analytics.completed_connection(
                    flow.first_seen,
                    flow.last_seen,
                    key.device_id,
                    key.remote_ip,
                    key.remote_port,
                    flow.upload_bytes + flow.download_bytes,
                )
        self._finish_classification(flow, completion)
        self._recent_flows.appendleft(flow)
        self._persist(flow)

    def _device_snapshot(
        self,
        device: DeviceState,
        now: float,
        *,
        active_flows: Iterable[FlowState] | None = None,
        recent_flows: Iterable[FlowState] | None = None,
    ) -> DeviceSnapshot:
        self._prune_rate_events(device, now)
        self._prune_dns(device, now)
        upload_window_bytes = sum(
            bucket.upload_bytes for bucket in device.rate_buckets.values()
        )
        download_window_bytes = sum(
            bucket.download_bytes for bucket in device.rate_buckets.values()
        )
        active_source = (
            self._active_flows.values() if active_flows is None else active_flows
        )
        recent_source = self._recent_flows if recent_flows is None else recent_flows
        active = [
            self._flow_snapshot(flow, device, now, active=True)
            for flow in active_source
            if flow.key.device_id == device.device_id
        ]
        recent = [
            self._flow_snapshot(flow, device, now, active=False)
            for flow in recent_source
            if flow.key.device_id == device.device_id
        ]
        destinations = [
            DestinationSnapshot(
                address=address,
                packets=state.packets,
                ip_bytes=state.ip_bytes,
                last_seen=state.last_seen,
                dns_name=self._dns_name(device, address, now),
            )
            for address, state in device.destinations.items()
        ]
        return DeviceSnapshot(
            device_id=device.device_id,
            stable_id=device.stable_id,
            ip=device.ip,
            mac=device.mac,
            current_ip=device.current_ip,
            previous_ips=tuple(
                address.ip for address in device.addresses if not address.current
            ),
            address_history=device.addresses,
            dhcp_hostname=device.dhcp_hostname,
            observed_hostnames=device.observed_hostnames,
            display_name=(
                device.alias
                or device.dhcp_hostname
                or device.mac
                or device.current_ip
                or device.stable_id
            ),
            first_seen=device.first_seen,
            last_seen=device.last_seen,
            upload_packets=device.upload_packets,
            download_packets=device.download_packets,
            upload_bytes=device.upload_bytes,
            download_bytes=device.download_bytes,
            upload_bytes_per_second=upload_window_bytes
            / self.config.rate_window_seconds,
            download_bytes_per_second=download_window_bytes
            / self.config.rate_window_seconds,
            active_flow_count=len(active),
            protocol_packets=dict(sorted(device.protocol_packets.items())),
            destinations=tuple(
                sorted(destinations, key=lambda item: (-item.ip_bytes, item.address))
            ),
            active_flows=tuple(
                sorted(active, key=lambda item: (-item.last_seen, item.flow_id))
            ),
            recent_flows=tuple(recent),
            ipv6_addresses=device.ipv6_addresses,
            ipv6_upload_bytes=device.ipv6_upload_bytes,
            ipv6_download_bytes=device.ipv6_download_bytes,
        )

    def _flow_snapshot(
        self, flow: FlowState, device: DeviceState, now: float, *, active: bool
    ) -> FlowSnapshot:
        return FlowSnapshot(
            flow_id=flow.flow_id,
            device_id=flow.key.device_id,
            protocol=flow.key.protocol,
            device_ip=flow.key.device_ip,
            device_port=flow.key.device_port,
            remote_ip=flow.key.remote_ip,
            remote_port=flow.key.remote_port,
            first_seen=flow.first_seen,
            last_seen=flow.last_seen,
            duration_seconds=max(0.0, flow.last_seen - flow.first_seen),
            upload_packets=flow.upload_packets,
            download_packets=flow.download_packets,
            upload_bytes=flow.upload_bytes,
            download_bytes=flow.download_bytes,
            status=flow.status,
            dns_name=(
                self._dns_name(device, flow.key.remote_ip, now)
                if active
                else flow.dns_name
            ),
            dns_observed_at=(
                device.dns_by_address[flow.key.remote_ip].last_seen
                if active and self._dns_name(device, flow.key.remote_ip, now)
                else (None if active else flow.dns_observed_at)
            ),
            classification=flow.classification,
            active=active,
        )

    def _dns_name(self, device: DeviceState, address: str, now: float) -> str | None:
        observation = device.dns_by_address.get(address)
        if observation is None:
            return None
        if now - observation.last_seen > self.config.dns_context_seconds:
            return None
        return observation.name

    def _prune_rate_events(self, device: DeviceState, now: float) -> None:
        cutoff = now - self.config.rate_window_seconds
        expired = [
            second
            for second, bucket in device.rate_buckets.items()
            if bucket.last_timestamp <= cutoff
        ]
        for second in expired:
            del device.rate_buckets[second]

    def _prune_dns(self, device: DeviceState, now: float) -> None:
        expired = [
            address
            for address, observation in device.dns_by_address.items()
            if now - observation.last_seen > self.config.dns_context_seconds
        ]
        for address in expired:
            del device.dns_by_address[address]

    def _finish_classification(self, flow: FlowState, reason: str) -> None:
        if flow.classification.finalized:
            return
        try:
            flow.classification = self.classifier.finalize(flow.flow_id, reason)
        except Exception as exc:  # noqa: BLE001
            self.classifier_error = type(exc).__name__
            flow.classification = replace(
                flow.classification,
                state="error",
                finalized=True,
                finalization_reason=reason,
            )

    def finish_classification(self, reason: str = "replay_eof") -> None:
        # Replay preserves the established last-packet live-flow snapshot semantics,
        # but no native states survive EOF. EOF is not a TCP close observation.
        with self._lock:
            for flow in self._active_flows.values():
                self._finish_classification(flow, reason)

    def _persist(self, flow: FlowState) -> None:
        if self.history:
            device = self._device_states[flow.key.device_id]
            self.history.record(
                self._flow_snapshot(
                    flow, device, flow.last_seen, active=False
                ).as_dict(),
                self._last_packet_timestamp or flow.last_seen,
            )

    def diagnostics(self) -> dict:
        with self._lock:
            classification = self.classifier.status()
            classification["boundary_error"] = self.classifier_error
            classification["healthy"] &= self.classifier_error is None
            return {
                "classification": classification,
                "history": self.history.status()
                if self.history
                else {"enabled": False, "healthy": True},
                "analytics": self.analytics.status()
                if self.analytics
                else {"enabled": False, "healthy": True},
                "flow_evictions": self.evicted_flows,
                "identity": {
                    "pending_touches": sum(
                        touch.pending_at is not None
                        for touch in self._identity_touches.values()
                    ),
                    "touch_limit": IDENTITY_TOUCH_LIMIT,
                    "write_deferrals": self._identity_write_deferrals,
                    "unaccounted_packets": self._identity_unaccounted_packets,
                    "unaccounted_ip_bytes": self._identity_unaccounted_bytes,
                    "capacity_rejections": self.identity_capacity_skips,
                },
            }

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._flush_identity_touches()
            finally:
                try:
                    for key in list(self._active_flows):
                        self._finalize(key, "shutdown")
                finally:
                    try:
                        self.classifier.close()
                    finally:
                        if self._owns_identity_store:
                            self.identity_store.close()
