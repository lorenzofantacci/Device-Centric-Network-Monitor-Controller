import base64
import io
import importlib.util
import json
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from gateway_monitor.config import AppConfig

SEED = Path(__file__).resolve().parents[1] / "appliance" / "seed.py"


class SeedTests(unittest.TestCase):
    def test_qemu_management_needs_no_default_route_and_rejects_other_links(self):
        spec = importlib.util.spec_from_file_location("lab_relay", SEED.with_name("relay.py"))
        module = importlib.util.module_from_spec(spec)
        with patch.multiple("socket", AF_VSOCK=40, VMADDR_CID_HOST=2, VMADDR_CID_ANY=0xFFFFFFFF, create=True):
            spec.loader.exec_module(module)
        expected = {
            "ifname": "enp0s1", "address": "02:dc:4e:00:00:01",
            "addr_info": [{"family": "inet", "local": "10.0.2.15"}],
        }
        wrong_mac = {**expected, "ifname": "upstream0", "address": "02:11:22:33:44:66"}
        self.assertEqual(module.qemu_management_interface([wrong_mac, expected]), "enp0s1")
        with self.assertRaisesRegex(RuntimeError, "management interface"):
            module.qemu_management_interface([wrong_mac])
        with self.assertRaisesRegex(RuntimeError, "management interface"):
            module.qemu_management_interface([expected, {**expected, "ifname": "other"}])

    def test_qemu_seed_uses_the_scoped_tcp_relay_and_keeps_native_defaults(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "device_centric_network_monitor-test.whl").touch()
            subprocess.run([sys.executable, SEED, root, root, "--provider", "qemu"], check=True)
            config = json.loads((root / "gateway-seed/user-data").read_text().split("\n", 1)[1])
            service = next(item["content"] for item in config["write_files"]
                           if item["path"] == "/etc/systemd/system/dcnmc-vsock.service")
            self.assertIn("relay.py qemu", service)
            self.assertIn("RestrictAddressFamilies=AF_INET AF_NETLINK", service)
            self.assertIn("User=nobody", service)
            self.assertEqual(config["growpart"]["mode"], "auto")

    def test_guest_network_is_limited_to_the_experimental_ipv4_path(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            wheel = root / "device_centric_network_monitor-test.whl"
            wheel.touch()
            subprocess.run([sys.executable, SEED, root, root], check=True)
            gateway = root / "gateway-seed"
            client = root / "client-seed"
            wan, lan, client_nic = (
                json.loads((directory / "network-config").read_text())["ethernets"][key]
                for directory, key in ((gateway, "wan"), (gateway, "lan"), (client, "lan"))
            )
            self.assertEqual(lan["addresses"], ["172.28.50.1/24"])
            self.assertTrue(client_nic["dhcp4"])
            self.assertTrue(wan["dhcp4"])
            for nic in (wan, lan, client_nic):
                self.assertFalse(nic["accept-ra"])
                self.assertEqual(nic["link-local"], [])
            for directory in (gateway, client):
                _, data = (directory / "user-data").read_text().split("\n", 1)
                config = json.loads(data)
                self.assertEqual(config["users"], [])
                self.assertFalse(config["ssh_pwauth"])
                self.assertEqual(config["growpart"]["mode"], "off")
                self.assertFalse(config["resize_rootfs"])
            config = json.loads((gateway / "user-data").read_text().split("\n", 1)[1])
            monitor = next(
                item for item in config["write_files"] if item["path"] == "/etc/dcnmc/config.toml"
            )
            AppConfig.from_mapping(tomllib.loads(monitor["content"]))
            dnsmasq = next(
                item for item in config["write_files"] if item["path"] == "/etc/dnsmasq.d/dcnmc-native.conf"
            )
            self.assertIn("resolv-file=/run/systemd/resolve/resolv.conf", dnsmasq["content"])
            archive = next(
                item for item in config["write_files"] if item["path"] == "/opt/dcnmc/payload.tgz"
            )
            self.assertEqual(archive["encoding"], "b64")
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(archive["content"]))) as payload:
                self.assertIn(wheel.name, payload.getnames())
                self.assertIn("native/ndpi_shim.c", payload.getnames())


if __name__ == "__main__":
    unittest.main()
