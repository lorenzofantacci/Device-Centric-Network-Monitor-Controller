# Agent implementation log

This log distinguishes repository work from validation that still requires the
privileged Linux gateway.

## 2026-08-30 — Planning milestone

### Evidence entering implementation

- The repository contained only `README.md` and `docs/lab-setup.md`.
- Git history contained no prior application source, configuration, tests, or
  deleted implementation.
- The supplied progress notes reported one gateway and Client A with forwarding
  and NAT, but those claims were not reproducible from repository artifacts.
- Client B, packet capture, flow reconstruction, UI, controls, and independent
  validation were not implemented.

### Decisions

- Build one Python service with live capture and PCAP replay feeding the same
  packet-normalization and tracking pipeline.
- Attribute devices on the LAN side before NAT using configured private IPv4
  addresses and observed Ethernet MAC addresses.
- Define a flow by protocol plus device/remote IPv4 addresses and ports, oriented
  from the device so both packet directions share one key.
- Count IPv4 `ip.len` bytes, excluding Ethernet overhead, and document that
  accounting definition for independent comparison.
- Keep live observations in memory. Persist only restrictions required for
  restart reconciliation.
- Bind the web interface to loopback and keep nftables ownership within one
  dedicated table.

### Validation status

- Planning inputs were audited read-only on macOS.
- No Linux networking or firewall claims have been validated.

## 2026-08-30 — Configuration and capture foundation

### Implemented

- Added the installable Python package and declared Flask/Scapy dependencies.
- Added strict TOML configuration for the LAN, gateway addresses, timeouts,
  loopback web endpoint, persistence path, and nftables executable.
- Added a shared packet-source interface with deterministic PCAP replay and a
  bounded-poll live capture implementation.
- Added normalization of Ethernet/IPv4/TCP/UDP metadata, TCP flags, IPv4
  `ip.len` accounting, and plaintext IPv4 DNS answers.

### Validation

- **Unit/fixture:** 9 tests passed for configuration, normalization, DNS, and
  ordered PCAP replay.
- **Local static:** Python bytecode compilation passed for `src` and `tests`.
- **Not yet validated:** live capture was not run; it requires the Linux gateway
  and packet-capture privileges.
