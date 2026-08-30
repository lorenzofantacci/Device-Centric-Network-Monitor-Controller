"""Validated application configuration loaded from TOML."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from pathlib import Path
from typing import Any


class ConfigurationError(ValueError):
    """Raised when configuration is missing, unsafe, or inconsistent."""


_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


def _positive_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigurationError(f"{name} must be a positive number")
    number = float(value)
    if number <= 0:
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
class AppConfig:
    monitor: MonitorConfig
    web: WebConfig
    storage: StorageConfig
    nftables: NftablesConfig

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> AppConfig:
        monitor_raw = _section(raw, "monitor")
        interface = monitor_raw.get("lan_interface")
        if not isinstance(interface, str) or not _INTERFACE_RE.fullmatch(interface):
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

        monitor = MonitorConfig(
            lan_interface=interface,
            internal_network=network,
            gateway_ips=frozenset(gateway_ips),
            tcp_idle_timeout_seconds=_positive_number(
                monitor_raw.get("tcp_idle_timeout_seconds", 300),
                "monitor.tcp_idle_timeout_seconds",
            ),
            tcp_closing_timeout_seconds=_positive_number(
                monitor_raw.get("tcp_closing_timeout_seconds", 30),
                "monitor.tcp_closing_timeout_seconds",
            ),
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
        database_value = storage_raw.get("database_path", "/var/lib/dcnmc/state.db")
        if not isinstance(database_value, str) or not database_value:
            raise ConfigurationError("storage.database_path must be a path string")
        storage = StorageConfig(database_path=Path(database_value))

        nft_raw = _optional_section(raw, "nftables")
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

        return cls(monitor=monitor, web=web, storage=storage, nftables=nftables)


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
