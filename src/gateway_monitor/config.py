"""Validated application configuration loaded from TOML."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from math import isfinite
from pathlib import Path
from typing import Any


class ConfigurationError(ValueError):
    """Raised when configuration is missing, unsafe, or inconsistent."""


_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_TOP_LEVEL_KEYS = frozenset(
    {"monitor", "web", "storage", "nftables", "dhcp", "classification", "history"}
)
_MONITOR_KEYS = frozenset(
    {
        "lan_interface",
        "internal_network",
        "gateway_ips",
        "tcp_idle_timeout_seconds",
        "tcp_closing_timeout_seconds",
        "udp_idle_timeout_seconds",
        "rate_window_seconds",
        "dns_context_seconds",
        "recent_flow_limit",
        "destination_limit",
    }
)
_WEB_KEYS = frozenset({"host", "port"})
_STORAGE_KEYS = frozenset({"database_path"})
_NFTABLES_KEYS = frozenset({"enabled", "binary"})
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


@dataclass(frozen=True, slots=True)
class WebConfig:
    host: str = "127.0.0.1"
    port: int = 8080


@dataclass(frozen=True, slots=True)
class StorageConfig:
    database_path: Path = Path("/var/lib/dcnmc/state.db")


@dataclass(frozen=True, slots=True)
class NftablesConfig:
    enabled: bool = True
    binary: Path = Path("/usr/sbin/nft")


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
class AppConfig:
    monitor: MonitorConfig
    web: WebConfig
    storage: StorageConfig
    nftables: NftablesConfig
    dhcp: DhcpConfig = DhcpConfig()
    classification: ClassificationConfig = ClassificationConfig()
    history: HistoryConfig = HistoryConfig()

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
        web = WebConfig(host=str(host_address), port=port)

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
        nftables = NftablesConfig(enabled=enabled, binary=binary)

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

        return cls(
            monitor=monitor,
            web=web,
            storage=storage,
            nftables=nftables,
            dhcp=dhcp,
            classification=classification,
            history=history,
        )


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
