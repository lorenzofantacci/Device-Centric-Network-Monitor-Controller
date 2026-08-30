# Ubuntu gateway installation

This is the supported installation procedure for Ubuntu 24.04 LTS. It contains
privileged commands and must be run only inside the gateway VM after taking a
snapshot and ensuring VMware console access.

## 1. Inspect before changing anything

```bash
ip -br link
ip -br address
ip route
sudo nft list ruleset
sysctl net.ipv4.ip_forward
```

Record the real WAN/LAN interface names and inspect any existing firewall. The
examples assume WAN `enp2s0`, LAN `enp26s0`, and `10.0.10.0/24`. Replace all
three consistently if the VM differs.

## 2. Configure the isolated network

The files under `deploy/netplan/` are examples, not automatic installers.
Review one appropriate file inside each VM, then install it as a file under
`/etc/netplan/` and use:

```bash
sudo netplan generate
sudo netplan try
```

`netplan try` provides rollback if connectivity is lost. Confirm that Client A
and Client B have no second/default route bypassing `10.0.10.1`.

## 3. Enable forwarding and baseline gateway policy

Review `deploy/99-dcnmc-forwarding.conf` and `deploy/gateway.nft`. The nft file
creates only `dcnmc_gateway_filter` and `dcnmc_gateway_nat`; it never flushes
the global ruleset.

On a fresh lab ruleset:

```bash
sudo install -m 0644 deploy/99-dcnmc-forwarding.conf \
  /etc/sysctl.d/99-dcnmc-forwarding.conf
sudo sysctl --system
sudo nft --check --file deploy/gateway.nft
sudo nft --file deploy/gateway.nft
sudo nft list table inet dcnmc_gateway_filter
sudo nft list table ip dcnmc_gateway_nat
```

To persist the baseline, integrate the two table blocks into the VM's reviewed
`/etc/nftables.conf` and enable `nftables.service`. Do not append duplicate
tables, overwrite an existing policy, or use `flush ruleset`. Reboot validation
is required.

## 4. Install the application

From a checked-out copy of this repository on the gateway:

```bash
sudo apt update
sudo apt install -y python3-venv nftables tcpdump tshark
sudo install -d -m 0755 /opt/dcnmc
sudo cp -a . /opt/dcnmc/source
sudo python3 -m venv /opt/dcnmc/venv
sudo /opt/dcnmc/venv/bin/python -m pip install /opt/dcnmc/source
sudo install -D -m 0644 deploy/config.toml /etc/dcnmc/config.toml
sudo install -D -m 0644 deploy/dcnmc.service \
  /etc/systemd/system/dcnmc.service
```

Edit `/etc/dcnmc/config.toml` and set the actual LAN interface, subnet, and
gateway address. Validate without capture or firewall changes:

```bash
/opt/dcnmc/venv/bin/dcnmc check-config \
  --config /etc/dcnmc/config.toml
```

## 5. Start the constrained service

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now dcnmc.service
sudo systemctl status dcnmc.service
sudo journalctl -u dcnmc.service -n 100 --no-pager
curl --fail http://127.0.0.1:8080/healthz
```

The service uses a dynamic user, a private state directory, loopback web access,
`CAP_NET_RAW`, and `CAP_NET_ADMIN`. It does not run as UID 0. Confirm the
effective unit before trusting this statement:

```bash
systemctl cat dcnmc.service
systemctl show dcnmc.service \
  -p User -p DynamicUser -p AmbientCapabilities -p CapabilityBoundingSet
```

View from the Mac through an SSH tunnel:

```bash
ssh -L 8080:127.0.0.1:8080 gateway-user@gateway-address
```

Then open `http://127.0.0.1:8080`.

## Updating or uninstalling

There is no in-place upgrade mechanism in v1. Reinstall from a reviewed commit,
restart the service, and repeat acceptance tests.

This version recognizes its table through the exact
`managed-by-dcnmc-v1` table comment. An unmarked `inet dcnmc` table—including a
table created by an earlier development build—is deliberately treated as
unowned, and startup fails without changing it. Before upgrading, inspect the
table and either preserve it under another name or explicitly delete it only
after confirming that it belongs to this application.

To stop application behavior without deleting policy:

```bash
sudo systemctl disable --now dcnmc.service
```

Stopping the process leaves the last `inet dcnmc` table in the kernel. To remove
only the application-owned table after reviewing it:

```bash
sudo nft list table inet dcnmc
sudo nft delete table inet dcnmc
```

Likewise, changing `nftables.enabled` to `false` stops future controller calls
but does not remove or inspect existing kernel rules. Do not interpret disabled
controls as proof that traffic is unrestricted.

Removing the baseline gateway tables or state database is deliberately not
automated because those are destructive actions and may affect connectivity or
the persisted restriction record.
