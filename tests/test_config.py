import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from gateway_monitor.config import AppConfig, ConfigurationError, load_config

VALID = {
    "monitor": {
        "lan_interface": "enp26s0",
        "internal_network": "10.0.10.0/24",
        "gateway_ips": ["10.0.10.1"],
    },
    "web": {"host": "127.0.0.1", "port": 8080},
    "storage": {"database_path": "/tmp/dcnmc-test-state.db"},
    "nftables": {"enabled": False, "binary": "/usr/sbin/nft"},
}


class ConfigTests(unittest.TestCase):
    def test_valid_config_and_defaults(self) -> None:
        config = AppConfig.from_mapping(VALID)
        self.assertEqual(str(config.monitor.internal_network), "10.0.10.0/24")
        self.assertEqual(config.monitor.tcp_idle_timeout_seconds, 300)
        self.assertEqual(config.monitor.destination_limit, 1000)
        self.assertEqual(config.monitor.device_capacity, 4096)
        self.assertEqual(config.monitor.packet_current_address_seconds, 3600)
        self.assertFalse(config.nftables.enabled)
        self.assertFalse(config.dhcp.enabled)
        self.assertEqual(config.dhcp.lease_file, Path("/var/lib/misc/dnsmasq.leases"))

    def test_identity_bounds_are_bounded_and_configurable(self) -> None:
        configured = AppConfig.from_mapping(
            {
                **VALID,
                "monitor": {
                    **VALID["monitor"],
                    "device_capacity": 8,
                    "packet_current_address_seconds": 60,
                },
            }
        )
        self.assertEqual(configured.monitor.device_capacity, 8)
        self.assertEqual(configured.monitor.packet_current_address_seconds, 60)
        disabled = AppConfig.from_mapping(
            {
                **VALID,
                "monitor": {
                    **VALID["monitor"],
                    "packet_current_address_seconds": 0,
                },
            }
        )
        self.assertEqual(disabled.monitor.packet_current_address_seconds, 0)
        for invalid in (
            {"device_capacity": 0},
            {"device_capacity": "8"},
            {"device_capacity": True},
            {"device_capacity": -4},
            {"packet_current_address_seconds": -1},
            {"packet_current_address_seconds": "60"},
            {"packet_current_address_seconds": True},
            {"unknown_key": 1},
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ConfigurationError):
                    AppConfig.from_mapping(
                        {**VALID, "monitor": {**VALID["monitor"], **invalid}}
                    )

    def test_validates_dhcp_lease_integration_strictly(self) -> None:
        configured = AppConfig.from_mapping(
            {
                **VALID,
                "dhcp": {
                    "enabled": True,
                    "lease_file": "/run/dnsmasq/dcnmc.leases",
                    "poll_seconds": 2,
                },
            }
        )
        self.assertTrue(configured.dhcp.enabled)
        self.assertEqual(configured.dhcp.poll_seconds, 2)
        for invalid in (
            {"enabled": "yes"},
            {"lease_file": "relative.leases"},
            {"poll_seconds": 0},
            {"unknown": True},
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ConfigurationError):
                    AppConfig.from_mapping({**VALID, "dhcp": invalid})

    def test_loads_toml(self) -> None:
        text = """
[monitor]
lan_interface = "lan0"
internal_network = "192.168.2.0/24"
gateway_ips = ["192.168.2.1"]
[nftables]
enabled = false
"""
        with TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.write_text(text, encoding="utf-8")
            config = load_config(path)
        self.assertEqual(config.monitor.lan_interface, "lan0")
        self.assertEqual(config.web.host, "127.0.0.1")

    def test_rejects_non_loopback_web_host(self) -> None:
        raw = {**VALID, "web": {"host": "0.0.0.0", "port": 8080}}
        with self.assertRaisesRegex(ConfigurationError, "loopback"):
            AppConfig.from_mapping(raw)

    def test_rejects_gateway_outside_network(self) -> None:
        raw = {
            **VALID,
            "monitor": {**VALID["monitor"], "gateway_ips": ["10.0.11.1"]},
        }
        with self.assertRaisesRegex(ConfigurationError, "outside"):
            AppConfig.from_mapping(raw)

    def test_rejects_network_without_client_capacity(self) -> None:
        raw = {
            **VALID,
            "monitor": {
                **VALID["monitor"],
                "internal_network": "10.0.10.0/31",
                "gateway_ips": ["10.0.10.0"],
            },
        }
        with self.assertRaisesRegex(ConfigurationError, "usable client"):
            AppConfig.from_mapping(raw)

    def test_rejects_network_whose_hosts_are_all_gateways(self) -> None:
        raw = {
            **VALID,
            "monitor": {
                **VALID["monitor"],
                "internal_network": "10.0.10.0/30",
                "gateway_ips": ["10.0.10.1", "10.0.10.2"],
            },
        }
        with self.assertRaisesRegex(ConfigurationError, "no usable"):
            AppConfig.from_mapping(raw)

    def test_rejects_non_private_internal_network(self) -> None:
        raw = {
            **VALID,
            "monitor": {
                **VALID["monitor"],
                "internal_network": "203.0.113.0/24",
                "gateway_ips": ["203.0.113.1"],
            },
        }
        with self.assertRaisesRegex(ConfigurationError, "RFC 1918"):
            AppConfig.from_mapping(raw)

    def test_rejects_gateway_broadcast_address(self) -> None:
        raw = {
            **VALID,
            "monitor": {**VALID["monitor"], "gateway_ips": ["10.0.10.255"]},
        }
        with self.assertRaisesRegex(ConfigurationError, "usable host"):
            AppConfig.from_mapping(raw)

    def test_rejects_unsafe_interface_name(self) -> None:
        raw = {
            **VALID,
            "monitor": {**VALID["monitor"], "lan_interface": 'lan0"; flush ruleset'},
        }
        with self.assertRaisesRegex(ConfigurationError, "interface"):
            AppConfig.from_mapping(raw)

    def test_rejects_linux_incompatible_interface_names(self) -> None:
        for interface in (".", "..", "lan:1", "lan/1", "lan 1", "a" * 16):
            with self.subTest(interface=interface):
                raw = {
                    **VALID,
                    "monitor": {**VALID["monitor"], "lan_interface": interface},
                }
                with self.assertRaisesRegex(ConfigurationError, "interface"):
                    AppConfig.from_mapping(raw)

    def test_rejects_unknown_top_level_section(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "unknown.*nftable"):
            AppConfig.from_mapping({**VALID, "nftable": {"enabled": False}})

    def test_rejects_unknown_nftables_key_instead_of_enabling_default(self) -> None:
        raw = {**VALID, "nftables": {"enable": False, "binary": "/usr/sbin/nft"}}
        with self.assertRaisesRegex(ConfigurationError, "unknown.*enable"):
            AppConfig.from_mapping(raw)

    def test_rejects_unknown_monitor_key(self) -> None:
        raw = {
            **VALID,
            "monitor": {**VALID["monitor"], "udp_idle_timeout_second": 1},
        }
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            AppConfig.from_mapping(raw)

    def test_rejects_relative_database_path(self) -> None:
        raw = {**VALID, "storage": {"database_path": "state.db"}}
        with self.assertRaisesRegex(ConfigurationError, "absolute persistent"):
            AppConfig.from_mapping(raw)

    def test_rejects_closing_timeout_not_shorter_than_idle_timeout(self) -> None:
        raw = {
            **VALID,
            "monitor": {
                **VALID["monitor"],
                "tcp_idle_timeout_seconds": 30,
                "tcp_closing_timeout_seconds": 30,
            },
        }
        with self.assertRaisesRegex(ConfigurationError, "must be shorter"):
            AppConfig.from_mapping(raw)

    def test_rejects_non_finite_timeout(self) -> None:
        raw = {
            **VALID,
            "monitor": {**VALID["monitor"], "udp_idle_timeout_seconds": float("nan")},
        }
        with self.assertRaisesRegex(ConfigurationError, "positive number"):
            AppConfig.from_mapping(raw)


if __name__ == "__main__":
    unittest.main()
