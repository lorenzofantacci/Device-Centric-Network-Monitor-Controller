# Lab topology

## Historical state

The original project notes reported this manually configured VMware topology:

```text
Internet
   |
VMware NAT
   |
Gateway
  enp2s0   WAN, DHCP
  enp26s0  LAN, 10.0.10.1/24
   |
Private Ethernet network
   |
Client A  10.0.10.11/24, default via 10.0.10.1
```

They also reported that Client A could ping `10.0.10.1` and `1.1.1.1`, with
IPv4 forwarding and nftables masquerading persistent across reboots.

Those claims predate the application, and the repository did not contain the VM
files, netplan, sysctl, nftables rules, command output, or packet captures needed
to verify them. Treat them as historical notes, not current validation.

## Validated v1 acceptance topology

```text
                 VMware NAT / WAN test peer
                            |
                   Gateway WAN (DHCP)
                   Gateway LAN 10.0.10.1/24
                            |
                  isolated private Ethernet
                      /                  \
       Client A 10.0.10.11       Client B 10.0.10.12
       default 10.0.10.1         default 10.0.10.1
```

Both clients must have exactly one virtual NIC on the private network. They must
not retain a VMware NAT adapter that bypasses the gateway. The gateway has one
WAN adapter and one LAN adapter.

Example netplan and gateway rules are under `deploy/`. Interface names must be
confirmed with `ip -br link` inside each VM; do not assume the historical names.
This two-client topology passed privileged Ubuntu 26.04 LTS ARM acceptance on
2026-09-03. The observed interface names, traffic/accounting results, and
limitations are recorded in
[`acceptance-2026-09-03.md`](acceptance-2026-09-03.md).

The later physical USB-Ethernet/COVR bridge deployment is separate from this
historical VM acceptance topology and is documented in
[`physical-deployment.md`](physical-deployment.md).
