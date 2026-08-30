# Minimal v1 implementation plan

1. Freeze the support contract in configuration and documentation: Ubuntu LTS,
   IPv4, static clients, one WAN/LAN gateway, loopback UI, metadata-only flows.
2. Create the Python package, validated TOML configuration, CLI, dependency
   manifest, and deterministic test harness.
3. Implement a packet-source abstraction with live LAN capture and PCAP replay.
4. Normalize Ethernet/IPv4/TCP/UDP/DNS metadata and explicitly define byte
   accounting.
5. Attribute packets to devices, determine direction, and maintain directional
   counters and rates.
6. Reconstruct device-oriented bidirectional TCP/UDP flows with TCP flag
   observations, closure, inactivity expiry, and bounded recent history.
7. Aggregate useful device information: active flows, endpoints, ports,
   protocols, traffic totals, rates, top destinations, and observed DNS context.
8. Provide a server-rendered device list, device detail, and flow detail UI.
9. Persist desired restrictions and reconcile an application-owned nftables
   table using safe, fixed subprocess arguments.
10. Add systemd, gateway forwarding/NAT examples, PCAP fixtures, tests,
    installation/operation documentation, and exact privileged acceptance steps.
11. Run all local tests, inspect the full diff against `main`, adversarially
    review and fix the implementation, then enumerate every remaining Linux/VM
    validation claim.

