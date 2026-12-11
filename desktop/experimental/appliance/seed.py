"""Build deterministic NoCloud directories for the isolated gateway and client."""
import argparse
import base64
import io
import json
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
WAN_MAC = "02:dc:4e:00:00:01"
LAN_MAC = "02:dc:4e:00:00:02"
CLIENT_MAC = "02:dc:4e:00:00:03"
LAN = "172.28.50.0/24"
GATEWAY = "172.28.50.1"
CLIENT = "172.28.50.16"


def write_file(target, text, mode="0644"):
    return {"path": target, "content": text, "permissions": mode}


def interface(mac, name=None, **settings):
    device = {
        "match": {"macaddress": mac},
        "accept-ra": False,
        "link-local": [],
        **settings,
    }
    if name:
        device["set-name"] = name
    return device


def write_seed(directory, name, network, files, commands, provider="native"):
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "meta-data").write_text(json.dumps({
        "instance-id": f"dcnmc-{provider}-{name}", "local-hostname": f"{provider}-lab-{name}",
    }))
    (directory / "network-config").write_text(json.dumps(network))
    (directory / "user-data").write_text("#cloud-config\n" + json.dumps({
        "ssh_pwauth": False, "disable_root": True,
        "users": [], "write_files": files, "runcmd": commands,
        "growpart": {"mode": "auto" if provider == "qemu" else "off"},
        "resize_rootfs": provider == "qemu",
        "bootcmd": [["systemctl", "mask", "--now", "serial-getty@hvc0.service"]],
        "output": {"all": ">> /var/log/cloud-init-output.log"},
    }))


def gateway_files(provider):
    qemu = provider == "qemu"
    relay_option = " qemu" if qemu else ""
    relay_families = "AF_INET AF_NETLINK" if qemu else "AF_VSOCK AF_INET"
    relay_capabilities = "AmbientCapabilities=CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_RAW\n" if qemu else ""
    return [
        write_file("/opt/dcnmc/relay.py", (HERE / "relay.py").read_text()),
        write_file("/opt/dcnmc/provision", (HERE / "gateway.sh").read_text(), "0755"),
        write_file("/etc/sysctl.d/70-dcnmc-native-lab.conf", "net.ipv4.ip_forward=1\n"),
        write_file("/etc/dnsmasq.d/dcnmc-native.conf", f"""interface=dcnlan
bind-dynamic
resolv-file=/run/systemd/resolve/resolv.conf
dhcp-authoritative
dhcp-range=172.28.50.10,172.28.50.30,255.255.255.0,2h
dhcp-host={CLIENT_MAC},{CLIENT}
dhcp-option=option:router,{GATEWAY}
dhcp-option=option:dns-server,{GATEWAY}
log-dhcp
"""),
        write_file("/etc/nftables.conf", f"""table ip dcnmc_lab_nat {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        iifname "dcnlan" oifname != "dcnlan" ip saddr {LAN} counter masquerade
    }}
}}
"""),
        write_file("/etc/dcnmc/config.toml", f"""[monitor]
lan_interface = "dcnlan"
internal_network = "{LAN}"
gateway_ips = ["{GATEWAY}"]

[web]
host = "127.0.0.1"
port = 8080

[storage]
database_path = "/var/lib/dcnmc/state.db"

[dhcp]
enabled = true
lease_file = "/var/lib/misc/dnsmasq.leases"
poll_seconds = 2

[nftables]
enabled = true
binary = "/usr/sbin/nft"

[classification]
enabled = true
library_path = "/opt/dcnmc/lib/libdcnmc_ndpi.so"

[history]
enabled = true
"""),
        write_file("/etc/systemd/system/dcnmc.service", """[Unit]
Description=DCNMC native lab monitor
After=network-online.target dnsmasq.service nftables.service
Wants=network-online.target

[Service]
ExecStart=/opt/dcnmc/venv/bin/dcnmc run --config /etc/dcnmc/config.toml
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/dcnmc

[Install]
WantedBy=multi-user.target
"""),
        write_file("/etc/systemd/system/dcnmc-vsock.service", f"""[Unit]
Description=DCNMC lab host-only management
After=dcnmc.service

[Service]
ExecStart=/usr/bin/python3 /opt/dcnmc/relay.py{relay_option}
User=nobody
Restart=on-failure
RestrictAddressFamilies={relay_families}
{relay_capabilities}NoNewPrivileges=yes
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
"""),
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("payload", type=Path)
    parser.add_argument("--provider", choices=("native", "qemu"), default="native")
    args = parser.parse_args()
    gateway = {"version": 2, "ethernets": {
        "wan": interface(WAN_MAC, dhcp4=True),
        "lan": interface(LAN_MAC, "dcnlan", addresses=[GATEWAY + "/24"]),
    }}
    gateway_seed = args.output / "gateway-seed"
    wheel = list(args.payload.glob("device_centric_network_monitor-*.whl"))
    if len(wheel) != 1:
        raise ValueError("Supply exactly one previously validated DCNMC wheel")
    # Let NoCloud read the ISO. Cloud-init preserves wheel filenames and
    # resource paths by writing one encoded archive to the guest filesystem.
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as payload:
        payload.add(wheel[0], arcname=wheel[0].name, recursive=False)
        for relative in (
            "tools/build_ndpi.sh",
            "tools/build_ndpi_shim.py",
            "native/ndpi_shim.c",
            "third_party/GPL-3.0.txt",
            "THIRD_PARTY_NOTICES.md",
        ):
            payload.add(REPOSITORY / relative, arcname=relative, recursive=False)
    encoded = base64.b64encode(archive.getvalue()).decode("ascii")
    files = gateway_files(args.provider) + [
        {**write_file("/opt/dcnmc/payload.tgz", encoded, "0600"), "encoding": "b64"}
    ]
    commands = [["/opt/dcnmc/provision"]]
    if args.provider == "qemu":
        install = REPOSITORY / "desktop/qemu/install-tc.sh"
        files.append(write_file("/opt/dcnmc/install-tc", install.read_text(), "0755"))
        commands = [["/opt/dcnmc/provision", "qemu"]]
    write_seed(gateway_seed, "gateway", gateway, files, commands, args.provider)
    client = {"version": 2, "ethernets": {
        "lan": interface(CLIENT_MAC, "dcnclient", dhcp4=True, optional=True),
    }}
    write_seed(args.output / "client-seed", "client", client, [
        write_file("/opt/dcnmc/client-check", (HERE / "client.sh").read_text(), "0755"),
        write_file("/etc/systemd/system/dcnmc-client-check.service", """[Unit]
Description=DCNMC native lab isolated test client
After=network.target
[Service]
ExecStart=/opt/dcnmc/client-check
StandardOutput=tty
TTYPath=/dev/hvc0
[Install]
WantedBy=multi-user.target
"""),
    ], [["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "dcnmc-client-check.service"]], args.provider)


if __name__ == "__main__":
    main()
