# Ubuntu gateway installation

> v1.2 Ubuntu ARM64 migration, live classification, restart and control checks
> passed: [gateway acceptance and limitations](acceptance-v1.2-gateway.md).
>
> v1.2 integration: see [nDPI integration and recent history](ndpi.md)
> for the pinned dependency, lifecycle, additive schema, upgrade/rollback,
> privacy boundaries and acceptance procedure. Earlier acceptance records
> describe their named release, not validation of the new classifier.

This is the supported installation procedure for Ubuntu 26.04 LTS. It contains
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
physical examples use the placeholder names WAN `enx-wan`, LAN `enx-lan`, and
`10.0.10.0/24`; replace both placeholders everywhere with the real names from
`ip -br link`. `enp2s0` is VMware management only and must not install the
normal Internet default route or DNS. Replace names consistently if the Linux
machine differs; DCNMC itself does not depend on VMware.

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

## 4. Install dnsmasq for LAN DHCP/DNS

DCNMC consumes dnsmasq lease observations; it does not implement DHCP or DNS.
Inspect the host's existing dnsmasq configuration first. The repository file is
an application-specific drop-in and must not replace `/etc/dnsmasq.conf`:

```bash
sudo apt install -y dnsmasq
sudo install -D -m 0644 deploy/dnsmasq.d/dcnmc.conf \
  /etc/dnsmasq.d/dcnmc.conf
sudo dnsmasq --test
sudo systemctl enable --now dnsmasq.service
sudo systemctl restart dnsmasq.service
sudo systemctl status dnsmasq.service
sudo cat /var/lib/misc/dnsmasq.leases
```

The example serves `10.0.10.100`–`10.0.10.199/24`, advertises gateway and DNS
`10.0.10.1`, and forwards DNS to `1.1.1.1` and `1.0.0.1`. Review these choices
for the deployment. The configured `dhcp.lease_file` must be readable by the
`dcnmc.service` dynamic user. Ubuntu's normal world-readable lease file works;
do not loosen permissions broadly if the local installation differs. Prefer a
dedicated readable lease path configured in both dnsmasq and DCNMC, or a narrow
systemd/ACL arrangement, then verify it with the service and journal. A missing
or unreadable configured lease file is reported by `/healthz` and makes health
unhealthy while packet capture continues.

## 5. Install the application

From a checked-out, reviewed release tree on the gateway, first follow the
[pinned native build and fresh-install procedure](ndpi.md#fresh-v120-install)
if enabling optional nDPI classification. Then install the verified release
wheel rather than an arbitrary working tree (substituting `<version>` with the
target release, e.g. `1.3.0`):

```bash
sudo apt update
sudo apt install -y python3-venv nftables dnsmasq tcpdump tshark
sudo install -d -m 0755 /opt/dcnmc
sha256sum --check device_centric_network_monitor-<version>-py3-none-any.whl.sha256
sudo python3 -m venv /opt/dcnmc/venv
sudo /opt/dcnmc/venv/bin/python -m pip install \
  ./device_centric_network_monitor-<version>-py3-none-any.whl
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

## 6. Start the constrained service

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now dcnmc.service
sudo systemctl status dcnmc.service
sudo journalctl -u dcnmc.service -n 100 --no-pager
curl --fail http://127.0.0.1:8080/healthz
```

The service uses a dynamic user, a private state directory, loopback web access,
`CAP_NET_RAW`, and `CAP_NET_ADMIN`. It does not run as UID 0. It reads the
configured dnsmasq lease file without modifying it. Confirm the effective unit
and lease access before trusting this statement:

```bash
systemctl cat dcnmc.service
systemctl show dcnmc.service \
  -p User -p DynamicUser -p AmbientCapabilities -p CapabilityBoundingSet
sudo journalctl -u dcnmc.service -n 100 --no-pager
curl --fail http://127.0.0.1:8080/healthz | python3 -m json.tool
```

View from the Mac through an SSH tunnel:

```bash
ssh -L 8080:127.0.0.1:8080 gateway-user@gateway-address
```

Then open `http://127.0.0.1:8080`.

## Updating or uninstalling

Upgrading a v1 database through v1.2 is additive: startup creates identity,
address, hostname, logical-policy and bounded completed-flow tables with
`CREATE TABLE IF NOT EXISTS`. Existing
`blocked_devices` and `blocked_destinations` rows are preserved as legacy exact
IP policy. They are not automatically mapped to a logical device because v1
stored no evidence proving historical IP ownership. Back up
`/var/lib/dcnmc/state.db`, reinstall from a reviewed commit, restart, inspect
the UI and both legacy/logical policy rows, and repeat acceptance tests. For a
v1.1 to v1.2 upgrade, use the exact backup, staged-native, config-addition,
restart and rollback sequence in [the v1.2 upgrade procedure](ndpi.md#v11-to-v120-upgrade).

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
