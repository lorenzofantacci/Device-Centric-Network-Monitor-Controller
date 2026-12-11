"""Validated application configuration loaded from TOML."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from math import isfinite
from pathlib import Path
from typing import Any

from .ipv6_policy import valid_mark


class ConfigurationError(ValueError):
    """Raised when configuration is missing, unsafe, or inconsistent."""


_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_TOP_LEVEL_KEYS = frozenset(
    {
        "monitor",
        "web",
        "storage",
        "nftables",
        "dhcp",
        "classification",
        "history",
        "analytics",
    }
)
_MONITOR_KEYS = frozenset(
    {
        "lan_interface",
        "internal_network",
        "gateway_ips",
        "ipv6_network",
        "ipv6_gateway_ips",
        "tcp_idle_timeout_seconds",
        "tcp_closing_timeout_seconds",
        "udp_idle_timeout_seconds",
        "rate_window_seconds",
        "dns_context_seconds",
        "recent_flow_limit",
        "destination_limit",
        "max_active_flows",
        "device_capacity",
        "packet_current_address_seconds",
    }
)
_WEB_KEYS = frozenset({"host", "port", "password_hash_file"})
_STORAGE_KEYS = frozenset({"database_path"})
_NFTABLES_KEYS = frozenset({"enabled", "binary", "ipv6_mac_block", "ipv6_forward_mark"})
_DHCP_KEYS = frozenset({"enabled", "lease_file", "poll_seconds"})
_RFC1918_NETWORKS = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)


def _positive_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigurationError(f"{name} must be a positive number")
    number = float(value)
    if not isfinite(number) or number <= 0:
        raise ConfigurationError(f"{name} must be a positive number")
    return number


def _positive_integer(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ConfigurationError(f"{name} must be a positive integer")
    return value


def _bounded_or_disabled_seconds(value: Any, name: str) -> float:
    """Validate an inactivity horizon; exactly 0 disables the expiry."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigurationError(f"{name} must be a non-negative number")
    number = float(value)
    if not isfinite(number) or number < 0:
        raise ConfigurationError(f"{name} must be a non-negative number")
    return number


@dataclass(frozen=True, slots=True)
class MonitorConfig:
    lan_interface: str
    internal_network: IPv4Network
    gateway_ips: frozenset[IPv4Address]
    tcp_idle_timeout_seconds: float = 300.0
    tcp_closing_timeout_seconds: float = 30.0
    udp_idle_timeout_seconds: float = 60.0
    rate_window_seconds: float = 5.0
    dns_context_seconds: float = 300.0
    recent_flow_limit: int = 200
    destination_limit: int = 1000
    max_active_flows: int = 16384
    device_capacity: int = 4096
    packet_current_address_seconds: float = 3600.0
    ipv6_network: IPv6Network | None = None
    ipv6_gateway_ips: frozenset[IPv6Address] = frozenset()


@dataclass(frozen=True, slots=True)
class WebConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    password_hash_file: Path | None = None


@dataclass(frozen=True, slots=True)
class StorageConfig:
    database_path: Path = Path("/var/lib/dcnmc/state.db")


@dataclass(frozen=True, slots=True)
class NftablesConfig:
    enabled: bool = True
    binary: Path = Path("/usr/sbin/nft")
    ipv6_mac_block: bool = False
    ipv6_forward_mark: int | None = None


@dataclass(frozen=True, slots=True)
class DhcpConfig:
    enabled: bool = False
    lease_file: Path = Path("/var/lib/misc/dnsmasq.leases")
    poll_seconds: float = 5.0


@dataclass(frozen=True, slots=True)
class ClassificationConfig:
    enabled: bool = False
    library_path: Path = Path("/opt/dcnmc/ndpi/lib/libdcnmc_ndpi.so")
    max_flows: int = 4096
    max_packets: int = 64


@dataclass(frozen=True, slots=True)
class HistoryConfig:
    enabled: bool = True
    retention_days: int = 7
    max_rows: int = 10000


@dataclass(frozen=True, slots=True)
class AnalyticsConfig:
    enabled: bool = True
    retention_days: int = 30
    max_rows: int = 100000
    security_enabled: bool = True
    scan_threshold: int = 24
    fanout_threshold: int = 80
    connection_threshold: int = 180
    indicator_file: Path | None = None


@dataclass(frozen=True, slots=True)
class AppConfig:
    monitor: MonitorConfig
    web: WebConfig
    storage: StorageConfig
    nftables: NftablesConfig
    dhcp: DhcpConfig = DhcpConfig()
    classification: ClassificationConfig = ClassificationConfig()
    history: HistoryConfig = HistoryConfig()
    analytics: AnalyticsConfig = AnalyticsConfig()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> AppConfig:
        _reject_unknown_keys(raw, _TOP_LEVEL_KEYS, "top level")
        monitor_raw = _section(raw, "monitor")
        _reject_unknown_keys(monitor_raw, _MONITOR_KEYS, "[monitor]")
        interface = monitor_raw.get("lan_interface")
        if not isinstance(interface, str) or not _valid_interface_name(interface):
            raise ConfigurationError(
                "monitor.lan_interface must be a valid Linux interface name"
            )

        network_value = monitor_raw.get("internal_network")
        if not isinstance(network_value, str):
            raise ConfigurationError("monitor.internal_network is required")
        try:
            network = ip_network(network_value, strict=True)
        except ValueError as exc:
            raise ConfigurationError(
                "monitor.internal_network must be a canonical IPv4 network"
            ) from exc
        if not isinstance(network, IPv4Network):
            raise ConfigurationError("only IPv4 internal networks are supported")
        if not any(network.subnet_of(private) for private in _RFC1918_NETWORKS):
            raise ConfigurationError(
                "monitor.internal_network must be an RFC 1918 private IPv4 network"
            )
        if network.prefixlen > 30:
            raise ConfigurationError(
                "monitor.internal_network must contain usable client addresses"
            )

        gateway_values = monitor_raw.get("gateway_ips")
        if not isinstance(gateway_values, list) or not gateway_values:
            raise ConfigurationError("monitor.gateway_ips must be a non-empty list")
        gateway_ips: set[IPv4Address] = set()
        for value in gateway_values:
            if not isinstance(value, str):
                raise ConfigurationError("monitor.gateway_ips entries must be strings")
            try:
                parsed = ip_address(value)
            except ValueError as exc:
                raise ConfigurationError(
                    f"invalid gateway IPv4 address: {value}"
                ) from exc
            if not isinstance(parsed, IPv4Address):
                raise ConfigurationError("only IPv4 gateway addresses are supported")
            if parsed not in network:
                raise ConfigurationError(
                    f"gateway address {parsed} is outside {network}"
                )
            if parsed in {network.network_address, network.broadcast_address}:
                raise ConfigurationError(
                    f"gateway address {parsed} is not a usable host address"
                )
            gateway_ips.add(parsed)

        usable_client_count = network.num_addresses - 2 - len(gateway_ips)
        if usable_client_count <= 0:
            raise ConfigurationError(
                "monitor.internal_network has no usable non-gateway client addresses"
            )

        tcp_idle_timeout = _positive_number(
            monitor_raw.get("tcp_idle_timeout_seconds", 300),
            "monitor.tcp_idle_timeout_seconds",
        )
        tcp_closing_timeout = _positive_number(
            monitor_raw.get("tcp_closing_timeout_seconds", 30),
            "monitor.tcp_closing_timeout_seconds",
        )
        if tcp_closing_timeout >= tcp_idle_timeout:
            raise ConfigurationError(
                "monitor.tcp_closing_timeout_seconds must be shorter than "
                "monitor.tcp_idle_timeout_seconds"
            )

        ipv6_network, ipv6_gateway_ips = _ipv6_scope(monitor_raw)
        monitor = MonitorConfig(
            lan_interface=interface,
            internal_network=network,
            gateway_ips=frozenset(gateway_ips),
            tcp_idle_timeout_seconds=tcp_idle_timeout,
            tcp_closing_timeout_seconds=tcp_closing_timeout,
            udp_idle_timeout_seconds=_positive_number(
                monitor_raw.get("udp_idle_timeout_seconds", 60),
                "monitor.udp_idle_timeout_seconds",
            ),
            rate_window_seconds=_positive_number(
                monitor_raw.get("rate_window_seconds", 5),
                "monitor.rate_window_seconds",
            ),
            dns_context_seconds=_positive_number(
                monitor_raw.get("dns_context_seconds", 300),
                "monitor.dns_context_seconds",
            ),
            recent_flow_limit=_positive_integer(
                monitor_raw.get("recent_flow_limit", 200),
                "monitor.recent_flow_limit",
            ),
            destination_limit=_positive_integer(
                monitor_raw.get("destination_limit", 1000),
                "monitor.destination_limit",
            ),
            max_active_flows=_bounded_integer(
                monitor_raw.get("max_active_flows", 16384),
                "monitor.max_active_flows",
                100000,
            ),
            device_capacity=_bounded_integer(
                monitor_raw.get("device_capacity", 4096),
                "monitor.device_capacity",
                1000000,
            ),
            packet_current_address_seconds=_bounded_or_disabled_seconds(
                monitor_raw.get("packet_current_address_seconds", 3600),
                "monitor.packet_current_address_seconds",
            ),
            ipv6_network=ipv6_network,
            ipv6_gateway_ips=ipv6_gateway_ips,
        )

        web_raw = _optional_section(raw, "web")
        _reject_unknown_keys(web_raw, _WEB_KEYS, "[web]")
        host = web_raw.get("host", "127.0.0.1")
        if not isinstance(host, str):
            raise ConfigurationError("web.host must be a loopback IPv4 address")
        try:
            host_address = ip_address(host)
        except ValueError as exc:
            raise ConfigurationError(
                "web.host must be a loopback IPv4 address"
            ) from exc
        if not isinstance(host_address, IPv4Address) or not host_address.is_loopback:
            raise ConfigurationError(
                "web.host must be loopback; use an SSH tunnel for remote access"
            )
        port = web_raw.get("port", 8080)
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            raise ConfigurationError("web.port must be an integer from 1 to 65535")
        web = WebConfig(
            host=str(host_address),
            port=port,
            password_hash_file=_optional_absolute(web_raw, "password_hash_file", "web"),
        )

        storage_raw = _optional_section(raw, "storage")
        _reject_unknown_keys(storage_raw, _STORAGE_KEYS, "[storage]")
        database_value = storage_raw.get("database_path", "/var/lib/dcnmc/state.db")
        if not isinstance(database_value, str) or not database_value:
            raise ConfigurationError("storage.database_path must be a path string")
        database_path = Path(database_value)
        if not database_path.is_absolute():
            raise ConfigurationError(
                "storage.database_path must be an absolute persistent path"
            )
        storage = StorageConfig(database_path=database_path)

        nft_raw = _optional_section(raw, "nftables")
        _reject_unknown_keys(nft_raw, _NFTABLES_KEYS, "[nftables]")
        enabled = nft_raw.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigurationError("nftables.enabled must be true or false")
        binary_value = nft_raw.get("binary", "/usr/sbin/nft")
        if not isinstance(binary_value, str):
            raise ConfigurationError("nftables.binary must be an absolute nft path")
        binary = Path(binary_value)
        if not binary.is_absolute() or binary.name != "nft":
            raise ConfigurationError(
                "nftables.binary must be an absolute path named nft"
            )
        ipv6_mac_block = nft_raw.get("ipv6_mac_block", False)
        if not isinstance(ipv6_mac_block, bool) or (
            ipv6_mac_block and (not enabled or monitor.ipv6_network is None)
        ):
            raise ConfigurationError(
                "nftables.ipv6_mac_block requires nftables and an IPv6 scope"
            )
        mark = nft_raw.get("ipv6_forward_mark")
        if mark is not None and (not ipv6_mac_block or not valid_mark(mark)):
            raise ConfigurationError(
                "ipv6_forward_mark requires ipv6_mac_block and one reserved bit"
            )
        nftables = NftablesConfig(
            enabled=enabled,
            binary=binary,
            ipv6_mac_block=ipv6_mac_block,
            ipv6_forward_mark=mark,
        )

        dhcp_raw = _optional_section(raw, "dhcp")
        _reject_unknown_keys(dhcp_raw, _DHCP_KEYS, "[dhcp]")
        dhcp_enabled = dhcp_raw.get("enabled", False)
        if not isinstance(dhcp_enabled, bool):
            raise ConfigurationError("dhcp.enabled must be true or false")
        lease_value = dhcp_raw.get("lease_file", "/var/lib/misc/dnsmasq.leases")
        if not isinstance(lease_value, str) or not lease_value:
            raise ConfigurationError("dhcp.lease_file must be an absolute path")
        lease_file = Path(lease_value)
        if not lease_file.is_absolute():
            raise ConfigurationError("dhcp.lease_file must be an absolute path")
        dhcp = DhcpConfig(
            enabled=dhcp_enabled,
            lease_file=lease_file,
            poll_seconds=_positive_number(
                dhcp_raw.get("poll_seconds", 5), "dhcp.poll_seconds"
            ),
        )

        classification_raw = _optional_section(raw, "classification")
        _reject_unknown_keys(
            classification_raw,
            frozenset({"enabled", "library_path", "max_flows", "max_packets"}),
            "[classification]",
        )
        history_raw = _optional_section(raw, "history")
        _reject_unknown_keys(
            history_raw,
            frozenset({"enabled", "retention_days", "max_rows"}),
            "[history]",
        )
        for name, values, default in (
            ("classification", classification_raw, False),
            ("history", history_raw, True),
        ):
            if not isinstance(values.get("enabled", default), bool):
                raise ConfigurationError(f"{name}.enabled must be true or false")
        library = classification_raw.get(
            "library_path", str(ClassificationConfig().library_path)
        )
        if not isinstance(library, str) or not Path(library).is_absolute():
            raise ConfigurationError("classification.library_path must be absolute")
        classification = ClassificationConfig(
            enabled=classification_raw.get("enabled", False),
            library_path=Path(library),
            max_flows=_bounded_integer(
                classification_raw.get("max_flows", 4096),
                "classification.max_flows",
                65536,
            ),
            max_packets=_bounded_integer(
                classification_raw.get("max_packets", 64),
                "classification.max_packets",
                255,
            ),
        )
        history = HistoryConfig(
            enabled=history_raw.get("enabled", True),
            retention_days=_bounded_integer(
                history_raw.get("retention_days", 7), "history.retention_days", 365
            ),
            max_rows=_bounded_integer(
                history_raw.get("max_rows", 10000), "history.max_rows", 1000000
            ),
        )
        analytics_raw = _optional_section(raw, "analytics")
        _reject_unknown_keys(
            analytics_raw,
            frozenset(AnalyticsConfig.__dataclass_fields__),
            "[analytics]",
        )
        defaults = AnalyticsConfig()
        booleans = {}
        for name in ("enabled", "security_enabled"):
            value = analytics_raw.get(name, getattr(defaults, name))
            if not isinstance(value, bool):
                raise ConfigurationError(f"analytics.{name} must be true or false")
            booleans[name] = value
        limits = {}
        for name, maximum in (
            ("retention_days", 90),
            ("max_rows", 300000),
            ("scan_threshold", 256),
            ("fanout_threshold", 256),
            ("connection_threshold", 10000),
        ):
            limits[name] = _bounded_integer(
                analytics_raw.get(name, getattr(defaults, name)),
                f"analytics.{name}",
                maximum,
            )
        analytics = AnalyticsConfig(
            **booleans,
            **limits,
            indicator_file=_optional_absolute(
                analytics_raw, "indicator_file", "analytics"
            ),
        )

        return cls(
            monitor=monitor,
            web=web,
            storage=storage,
            nftables=nftables,
            dhcp=dhcp,
            classification=classification,
            history=history,
            analytics=analytics,
        )


def _ipv6_scope(
    raw: Mapping[str, Any],
) -> tuple[IPv6Network | None, frozenset[IPv6Address]]:
    prefix = raw.get("ipv6_network")
    gateways = raw.get("ipv6_gateway_ips", [])
    if prefix is None and gateways == []:
        return None, frozenset()
    try:
        if not isinstance(prefix, str):
            raise ValueError
        network = IPv6Network(prefix)
        # Routed global unicast or a locally assigned ULA prefix.
        if not any(
            network.subnet_of(IPv6Network(allowed))
            for allowed in ("2000::/3", "fd00::/8")
        ):
            raise ValueError
        if not isinstance(gateways, list) or not gateways:
            raise ValueError
        addresses = frozenset(
            IPv6Address(value)
            for value in gateways
            if isinstance(value, str) and "%" not in value
        )
        if len(addresses) != len(gateways) or any(
            address not in network or address == network.network_address
            for address in addresses
        ):
            raise ValueError
    except ValueError as exc:
        raise ConfigurationError(
            "monitor IPv6 requires a unicast prefix and matching gateway addresses"
        ) from exc
    return network, addresses


def _optional_absolute(raw: Mapping[str, Any], key: str, section: str) -> Path | None:
    if key not in raw:
        return None
    value = raw[key]
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ConfigurationError(f"{section}.{key} must be an absolute file path")
    return Path(value)


def _section(raw: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = raw.get(name)
    if not isinstance(value, Mapping):
        raise ConfigurationError(f"missing [{name}] section")
    return value


def _optional_section(raw: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = raw.get(name, {})
    if not isinstance(value, Mapping):
        raise ConfigurationError(f"[{name}] must be a table")
    return value


def _reject_unknown_keys(
    raw: Mapping[str, Any], allowed: frozenset[str], location: str
) -> None:
    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise ConfigurationError(
            f"unknown configuration key(s) at {location}: {', '.join(unknown)}"
        )


def _valid_interface_name(value: str) -> bool:
    return value not in {".", ".."} and _INTERFACE_RE.fullmatch(value) is not None


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path)
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigurationError(
            f"cannot read configuration {config_path}: {exc}"
        ) from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigurationError(f"invalid TOML in {config_path}: {exc}") from exc
    return AppConfig.from_mapping(raw)


def _bounded_integer(value: Any, name: str, maximum: int) -> int:
    result = _positive_integer(value, name)
    if result > maximum:
        raise ConfigurationError(f"{name} must be at most {maximum}")
    return result
