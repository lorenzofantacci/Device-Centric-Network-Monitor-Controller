# Device-Centric Network Monitor & Controller

A deliberately small Python application for observing and restricting IPv4
client traffic on a Linux gateway.

## Status

Version 1.2.0 added optional pinned nDPI 5.0 protocol/application evidence and
bounded persistent completed-flow summaries, and passed its privileged Ubuntu
26.04 ARM64 gateway acceptance. See
[configuration, dependency, privacy and acceptance details](docs/ndpi.md) and
the [gateway acceptance record](docs/acceptance-v1.2-gateway.md).

Since v1.2.0 the application has gained live traffic analytics with security
observations, an operator policy editor (device groups, bandwidth caps,
quarantine and schedules), per-device bandwidth shaping, IPv6 observation with
optional MAC-based IPv6 enforcement (lab-validated only), a redesigned canvas
network map, and a macOS desktop application for gateway management. See
[docs/observability.md](docs/observability.md) and
[desktop/README.md](desktop/README.md). An independent engineering audit, the
cross-MAC identity-hijack fix with regression evidence, bounded logical-device
capacity, and the physical gateway deployment qualification are recorded in
[DCNMC_ENGINEERING_REPORT.md](DCNMC_ENGINEERING_REPORT.md). The v1.1 and v1
acceptance records below remain specific to those releases.


The v1.1 identity milestone is complete. The application now keeps persistent
logical devices, MAC and DHCP-hostname observations, and current and historical
IPv4 address evidence. Live traffic counters remain in memory; this branch
adds completed metadata history.

**Privileged physical v1.1 acceptance passed** on the real Ubuntu gateway.
Additive migration, constrained systemd operation, dnsmasq lease access,
identity continuity through DHCP address changes, flow-address evidence,
logical policy movement, unblock recovery, and restart persistence all passed.
See the concise
[`v1.1 physical acceptance record`](docs/acceptance-v1.1.0.md).

**Privileged Linux-gateway validation passed on 2026-09-03** in the documented
Ubuntu 26.04 LTS ARM three-VM lab. Live AF_PACKET capture, exact tshark
accounting, routing/NAT, systemd capabilities and reboot recovery, nftables
enforcement, persistence, failure reporting, and ownership-collision safety all
passed. See the
[`acceptance evidence`](docs/acceptance-2026-09-03.md) and repeat
[`docs/validation.md`](docs/validation.md) after material deployment changes.

## What it does

- Captures Ethernet/IPv4 traffic on a configured gateway LAN interface or
  replays a PCAP through the same pipeline.
- Attributes traffic to LAN clients by private IP and observed
  MAC address, then groups observations by logical device without rewriting the
  IP recorded on each flow.
- Reads a configured dnsmasq lease file and persists DHCP-aware address and
  hostname history in SQLite.
- Combines both directions of a TCP or UDP conversation into a device-oriented
  flow.
- Optionally classifies each TCP/UDP flow with the pinned external nDPI engine;
  unknown traffic stays unclassified and classification never drives policy.
- Reports directional packets and IPv4 `ip.len` bytes, rates, endpoints, ports,
  protocol counts, top destinations, and time-bounded plaintext DNS context.
- Serves a loopback-only network, device, and flow interface.
- Persists logical whole-device and exact device/forwarded-destination IPv4
  restrictions. Their effective nftables addresses follow the current device
  address.
- Reconciles those restrictions into the application-owned `inet dcnmc`
  nftables table, using an explicit ownership marker and kernel handle so a
  same-named unrelated table is preserved.
- Retains bounded per-device, per-protocol traffic analytics and reports
  fixed-window security observations. Both are evidence only and never drive
  policy.
- Offers an operator policy editor with device groups, bandwidth caps,
  quarantine windows and scheduled restrictions, reconciled through the same
  owned nftables table.
- Optionally shapes per-device IPv4/IPv6 upload and download rates with
  HTB/IFB from an operator-supplied plan, preserving an existing root queue.
- Observes routed IPv6 addresses per device and, only when explicitly
  enabled, enforces outbound IPv6 restrictions by known LAN MAC.

It stores identity, restriction policy, bounded analytics summaries, and
bounded completed flow/classification summaries. Packet payloads are never
persisted. Classification and security observations never drive policy.

## Evidence model

- **Observed network facts:** captured client/remote IPv4 addresses, ports,
  transport, timestamps, TCP flags, and directional IPv4 byte/packet counts.
- **DNS evidence:** opportunistic, time-bounded plaintext DNS A answers seen for
  a device and destination. A name is context, not proof of a visit or of the
  application that opened a flow.
- **nDPI evidence:** the pinned external engine's protocol, application,
  category, confidence, IDs, state, and version. These fields remain separate
  from DNS and can remain unknown.
- **Inference:** DCNMC does not turn DNS or nDPI labels into claims about URLs,
  content, human intent, security, or policy decisions.
- **Active state:** current flows, rates, counters, destinations, and expiring
  DNS context are process memory and reset on restart.
- **Completed history:** bounded SQLite rows snapshot completed flow metadata,
  observed client IP, packet/byte totals, last packet-correlated DNS context,
  and nDPI result. They survive restart but do not repopulate active state.

## Architecture

```text
dnsmasq leases ---------------------> persistent identity/address observations
Client A/B -> gateway LAN -> capture -> normalization -> attribution by identity
                                              -> flow/device aggregation -> UI

UI policy action -> SQLite desired state -> checked nft transaction
                                      -> inet dcnmc/FORWARD drop rules

gateway FORWARD -> gateway NAT/WAN -> Internet
```

Capture occurs on the LAN before outbound masquerading, where client addresses
are still visible. See [`docs/architecture.md`](docs/architecture.md) for exact
attribution, flow, expiry, accounting, and control semantics.

## Safe local replay

These commands do not alter routes or firewall state:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
ruff check src tests tools
ruff format --check src tests tools
python -m unittest discover -s tests -v
dcnmc check-config --config config.example.toml
dcnmc replay --config config.example.toml \
  --pcap tests/fixtures/reference.pcap --pretty
dcnmc serve-replay --config config.example.toml \
  --pcap tests/fixtures/reference.pcap
```

The replay UI listens at `http://127.0.0.1:8080`, disables enforcement, and
labels itself monitoring-only. The committed PCAP contains synthetic TEST-NET
traffic for two clients, not real user data.

## Linux gateway deployment

The supported v1 target is Ubuntu 26.04 LTS (privileged-validated on ARM64) with:

- one DHCP-configured WAN interface;
- one Ethernet LAN interface with `10.0.10.1/24`;
- dnsmasq for DHCP/DNS on the private LAN (static addresses remain supported);
- Python 3.11 or newer, nftables, dnsmasq, tcpdump, and optional
  Wireshark/tshark;
- `CAP_NET_RAW` for capture and `CAP_NET_ADMIN` for nftables reconciliation.

Read [`docs/installation.md`](docs/installation.md) before using the artifacts
under `deploy/`. They are examples that must be reviewed against the VM's real
interface names and existing ruleset. Never apply them blindly over SSH without
VM console access.

## CLI

```text
dcnmc check-config --config PATH
dcnmc replay --config PATH --pcap PATH [--pretty]
dcnmc serve-replay --config PATH --pcap PATH
dcnmc run --config PATH
dcnmc hash-password
dcnmc backup --config PATH --output PATH
dcnmc shaping apply|status|remove --plan PATH
```

`run` is the only command that opens live capture or invokes nftables, and only
when `nftables.enabled = true`; `shaping apply` additionally owns Linux traffic
control for its planned interfaces. The web service rejects non-loopback bind
addresses.

Configuration is strict: unknown sections or keys are rejected, private client
subnets must be RFC 1918, and `check-config` prints the effective nftables
enforcement state. Use an SSH tunnel for remote viewing:

```bash
ssh -L 8080:127.0.0.1:8080 gateway-user@gateway-address
```

## Tests

```bash
ruff check src tests tools
ruff format --check src tests tools
python -m unittest discover -s tests -v
python -m compileall -q src tests tools
```

The tests include dnsmasq parsing, address changes/reuse, identity persistence
and recovery, logical policy following, a committed PCAP replay, multi-device
endpoint collisions, TCP FIN/RST and expiry, UDP expiry, DNS context, SQLite
reopen, nftables failure paths, hostile persisted values, CSRF, health
reporting, CLI output, analytics retention, the operator policy editor, IPv6
observation and shaping. The browser suites run with
`node --test tests/*.test.js`; the macOS desktop core has its own Swift test
target under `desktop/`.

## Honest limitations

- The production datapath is IPv4. Routed IPv6 observation and optional
  MAC-based IPv6 enforcement are implemented but lab-validated only; IPv6
  classification and fragment reassembly remain pending. DHCP integration
  consumes dnsmasq state; DCNMC is not a DHCP server.
- TCP/UDP metadata flows, not TCP byte-stream reconstruction.
- No IPv4 fragment reassembly, payload retention, TLS decryption, domain
  blocking, or security verdicts. Optional nDPI classification has encrypted
  traffic limitations and does not reconstruct browser history.
- DNS names are opportunistic, expiring observations—not proof of which
  application produced a connection.
- A LAN MAC is the strongest local identity observation in this milestone, but
  is not claimed to be permanent or globally unique. Private/randomized MACs
  and MAC changes can intentionally appear as new logical devices.
- Packets without a valid unicast MAC retain address evidence but cannot prove
  identity across IP reuse. No vendor/OUI database is bundled.
- Human-activity inference and classifier-driven enforcement remain deferred;
  DNS context and nDPI protocol/application evidence are presented separately.
- Destination restrictions accept only addresses outside the configured LAN;
  gateway and same-subnet destinations do not traverse the forward hook and are
  therefore rejected rather than presented as enforceable.
- Counters can differ from other tools if capture windows, interfaces, filters,
  loss, or byte definitions differ.
- Replay event time is monotonic in delivery order; stale replay packets are
  ignored, so exact comparison requires ordered PCAPs. Live capture instead
  counts backward-timestamp traffic at the current logical time while refusing
  to learn potentially older DNS context from it.
- Rate state uses bounded one-second buckets; a rolling-window boundary can
  include up to one additional second. Per-device destination history retains
  only the most recently observed configured number of distinct addresses.
- One gateway process, in-memory live traffic state, persistent identity state,
  and no production throughput claim.
- Desired SQLite policy is distinguished from last-confirmed applied kernel
  policy. Failed reconciliation remains visible and makes enforcement health
  unhealthy until a later successful reconciliation.
- Disabling the controller does not inspect or remove a table left by an earlier
  enabled run; the UI reports kernel enforcement state as unknown.
- The local test suite alone cannot prove Linux privileges, routing/NAT
  persistence, nftables hook interaction, dnsmasq file permissions, or physical
  address-change behavior; the documented privileged acceptance runs cover
  those release claims for the tested gateways.

The proven physical layout and repeatable v1.1 acceptance procedure are
documented in
[`docs/physical-deployment.md`](docs/physical-deployment.md) and
[`docs/validation.md`](docs/validation.md).

The repeatable acceptance procedure is in
[`docs/validation.md`](docs/validation.md); the exact completed run and its
environment-specific evidence are recorded in
[`docs/acceptance-2026-09-03.md`](docs/acceptance-2026-09-03.md). The completed
v1.1 identity acceptance is recorded separately in
[`docs/acceptance-v1.1.0.md`](docs/acceptance-v1.1.0.md).
Final v1.2.0 artifact and release checks are recorded in
[`docs/acceptance-v1.2.0.md`](docs/acceptance-v1.2.0.md).

## License

This repository's original code and documentation are available under the
[MIT License](LICENSE). Third-party dependencies retain their own licenses.
