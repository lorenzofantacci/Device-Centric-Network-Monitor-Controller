# Proven physical gateway topology

> v1.2 Ubuntu ARM64 migration, live classification, restart and control checks
> passed: [gateway acceptance and limitations](acceptance-v1.2-gateway.md).
>
> v1.2 branch extension: see [nDPI integration and recent history](ndpi.md)
> for the pinned dependency, lifecycle, additive schema, upgrade/rollback,
> privacy boundaries and acceptance procedure. Earlier acceptance records
> describe their named release, not validation of the new classifier.

The v1 packet/accounting/control path has been exercised on a real physical
datapath hosted by an Ubuntu gateway VM. This documents observed deployment
evidence; it does not make VMware a software requirement.

```text
house router 192.168.70.1
  -> USB Ethernet WAN enxc8a362bdedc6 (DHCP/default route)
  -> Ubuntu gateway VM (forwarding, nftables, NAT, dnsmasq, DCNMC)
  -> USB Ethernet LAN enx6c1ff7eb5071 (10.0.10.1/24)
  -> D-Link COVR-2200 Point A in Bridge Mode
  -> Wi-Fi clients

VMware management enp2s0 (172.16.211.x, no default route/DNS)
old private LAN enp26s0 (unused in the physical datapath)
```

Independent captures observed private `10.0.10.x` client addresses on the LAN
and the gateway's `192.168.70.x` address on the WAN, with successful TCP, UDP,
QUIC, DNS, and HTTP traffic. Device blocking was behaviorally confirmed on a
real iPhone and recovered after unblock. Reboot persistence was also confirmed
for the v1 datapath.

The v1.1 identity acceptance passed on this physical path. One test handset,
retaining the same observed private MAC, moved through `10.0.10.140`,
`10.0.10.141`, and `10.0.10.142`. DCNMC kept one logical device, made the newest
address current, retained the earlier addresses as history, preserved the
client IP present on each flow, and moved a logical block to the new current
address. Connectivity remained blocked after the transition and recovered on
unblock. Identity/history and normal operation survived restart. See
[`acceptance-v1.1.0.md`](acceptance-v1.1.0.md).

DHCP hostnames are client-supplied observations. MAC addresses can be private
or change over time. Neither is presented as an infallible global identity.

The physical interface names in `deploy/` are site examples. On a normal Linux
machine with two interfaces, substitute its actual WAN/LAN names after console
and rollback preparation. Do not change the Mac host's routes, forwarding, or
firewall for DCNMC deployment.
