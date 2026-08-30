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
    "storage": {"database_path": "state.db"},
    "nftables": {"enabled": False, "binary": "/usr/sbin/nft"},
}


class ConfigTests(unittest.TestCase):
    def test_valid_config_and_defaults(self) -> None:
        config = AppConfig.from_mapping(VALID)
        self.assertEqual(str(config.monitor.internal_network), "10.0.10.0/24")
        self.assertEqual(config.monitor.tcp_idle_timeout_seconds, 300)
        self.assertEqual(config.monitor.destination_limit, 1000)
        self.assertFalse(config.nftables.enabled)

    def test_loads_toml(self) -> None:
        text = """
[monitor]
lan_interface = "lan0"
internal_network = "192.0.2.0/24"
gateway_ips = ["192.0.2.1"]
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


if __name__ == "__main__":
    unittest.main()
