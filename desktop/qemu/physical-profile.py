#!/usr/bin/env python3
"""Build a local, offline rehearsal seed from a verified gateway backup.

The generated profile has a management-only virtio NIC and matches both
Ethernet roles by their recorded MACs. It does not attach USB devices.
"""
import argparse
import base64
import io
import json
import re
import tarfile
import tomllib
from pathlib import Path

RELAY = Path(__file__).resolve().parents[1] / "experimental/appliance/relay.py"
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def create_seed(destination, archive, identity):
    roles = json.loads(identity.read_text())["roles"]
    wan, lan = (roles[role]["mac"].lower() for role in ("WAN", "LAN"))
    if not MAC.fullmatch(wan) or not MAC.fullmatch(lan) or wan == lan:
        raise ValueError("WAN and LAN must have distinct recorded Ethernet MACs.")
    wan_link, lan_link = ("enx" + value.replace(":", "") for value in (wan, lan))
    with tarfile.open(archive) as backup:
        def take(name):
            member = backup.getmember(name)
            if not member.isfile():
                raise ValueError(f"Expected a regular backup file: {name}")
            with backup.extractfile(member) as stream:
                return stream.read()

        config = take("etc/dcnmc/config.toml").decode()
        view = tomllib.loads(config)
        if view["monitor"]["lan_interface"] != lan_link or view["web"]["host"] != "127.0.0.1":
            raise ValueError("The saved monitor does not match the physical LAN or loopback web service.")
        config = config.replace("/opt/dcnmc/ndpi/lib/libdcnmc_ndpi.so", "/opt/dcnmc/lib/libdcnmc_ndpi.so")
        nat = take("etc/nftables.conf").decode()
        if "flush ruleset" in nat or f'oifname "{wan_link}"' not in nat or not nat.lstrip().startswith("table ip nat {"):
            raise ValueError("Verify the saved IPv4 masquerade configuration before continuing.")
        nat = nat.replace("table ip nat {", "table ip dcnmc_physical_nat {", 1)
        restored = io.BytesIO()
        checks = json.loads(take("database-check.json"))
        with tarfile.open(fileobj=restored, mode="w:gz") as payload:
            for entry in backup:
                target = entry.name
                if entry.isfile() and (
                    target.startswith(("var/lib/dcnmc/", "var/lib/dcnmc-diagnostics/"))
                    or target == "var/lib/misc/dnsmasq.leases"
                ):
                    raw = take(target)
                    item = tarfile.TarInfo(target)
                    item.size = len(raw)
                    item.mode = 0o600
                    payload.addfile(item, io.BytesIO(raw))
        files = [
            ("/etc/dcnmc/config.toml", config, "0600"),
            ("/etc/dnsmasq.d/dcnmc-native.conf", take("etc/dnsmasq.d/dcnmc.conf").decode(), "0644"),
            ("/etc/nftables.conf", nat, "0644"),
            ("/opt/dcnmc/relay.py", RELAY.read_text(), "0644"),
            ("/etc/systemd/system/dcnmc-diagnostics.service",
             take("etc/systemd/system/dcnmc-diagnostics.service").decode(), "0644"),
            ("/usr/local/sbin/dcnmc-diagnostics", take("usr/local/sbin/dcnmc-diagnostics").decode(), "0755"),
            ("/opt/dcnmc/rehearsal-check.json", json.dumps(checks), "0600"),
            ("/opt/dcnmc/rehearse.py", Path(__file__).with_name("physical-rehearsal.py").read_text(), "0700"),
        ]
    def match(mac, name, **settings):
        return {"match": {"macaddress": mac}, "set-name": name,
                "dhcp6": False, "accept-ra": False, "link-local": [], "optional": True, **settings}

    management = match("02:dc:4e:00:00:01", "dcmanage", addresses=["10.0.2.15/24"])
    network = {"version": 2, "ethernets": {
        "management": management,
        "wan": match(wan, wan_link, dhcp4=True, **{"dhcp4-overrides": {"route-metric": 100}}),
        "lan": match(lan, lan_link, addresses=["10.0.10.1/24"]),
    }}
    config = {
        "ssh_pwauth": False,
        "disable_root": True,
        "growpart": {"mode": "off"},
        "resize_rootfs": False,
        "write_files": [
            {"path": path, "content": content, "permissions": mode}
            for path, content, mode in files
        ] + [{"path": "/opt/dcnmc/rehearsal.tgz", "permissions": "0600", "encoding": "b64",
              "content": base64.b64encode(restored.getvalue()).decode()}],
        "runcmd": [["sh", "-c", "/usr/bin/python3 /opt/dcnmc/rehearse.py >/dev/hvc0 2>&1"]],
    }
    destination.mkdir(mode=0o700)
    (destination / "meta-data").write_text("instance-id: dcnmc-physical-qualification-1\nlocal-hostname: dcnmc-physical-qualification\n")
    (destination / "network-config").write_text(json.dumps(network))
    (destination / "user-data").write_text("#cloud-config\n" + json.dumps(config))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("backup", type=Path)
    parser.add_argument("adapter_identity", type=Path)
    args = parser.parse_args()
    create_seed(args.destination, args.backup, args.adapter_identity)
