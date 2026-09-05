# Proven physical gateway topology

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

The identity regression that motivated v1.1 was the same observed MAC
`d2:e9:27:49:d7:85` moving from manually assigned `10.0.10.11` to dnsmasq lease
`10.0.10.139`. The v1.1 acceptance target is one logical device with `.139`
current and `.11` retained as historical address evidence.

Example current leases also included:

- `78:31:c1:e7:d8:4d`, `10.0.10.136`, DHCP hostname `Fantaccis-iMac`;
- `0c:b6:d2:92:9e:f2`, `10.0.10.122`, DHCP hostname `COVR-2200`.

DHCP hostnames are client-supplied observations. MAC addresses can be private
or change over time. Neither is presented as an infallible global identity.

The physical interface names in `deploy/` are site examples. On a normal Linux
machine with two interfaces, substitute its actual WAN/LAN names after console
and rollback preparation. Do not change the Mac host's routes, forwarding, or
firewall for DCNMC deployment.
