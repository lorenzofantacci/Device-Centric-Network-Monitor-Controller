# Device-Centric Network Monitor & Controller

A deliberately small Python application for observing and restricting IPv4
client traffic on a Linux gateway.

## Status

The complete minimal-v1 code path is implemented. Configuration, PCAP replay,
packet normalization, device attribution, flow tracking, aggregation, the web
interface, SQLite policy persistence, and nftables transaction generation are
covered by local automated tests.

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
- Attributes traffic to static-addressed LAN clients by private IP and observed
  MAC address.
- Combines both directions of a TCP or UDP conversation into a device-oriented
  flow.
- Reports directional packets and IPv4 `ip.len` bytes, rates, endpoints, ports,
  protocol counts, top destinations, and time-bounded plaintext DNS context.
- Serves a loopback-only network, device, and flow interface.
- Persists whole-device and exact device/forwarded-destination IPv4
  restrictions.
- Reconciles those restrictions into the application-owned `inet dcnmc`
  nftables table, using an explicit ownership marker and kernel handle so a
  same-named unrelated table is preserved.

It stores restriction policy, not packet payloads or traffic history.

## Architecture

```text
Client A/B -> gateway LAN -> capture -> normalization -> attribution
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
- static clients `10.0.10.11` and `10.0.10.12` using the gateway as their only
  default route;
- Python 3.11 or newer, nftables, tcpdump, and optional Wireshark/tshark;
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
```

`run` is the only command that opens live capture or invokes nftables, and only
when `nftables.enabled = true`. The web service rejects non-loopback bind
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

The tests include a committed PCAP replay, multi-device endpoint collisions,
TCP FIN/RST and expiry, UDP expiry, DNS context, SQLite reopen, nftables failure
paths, hostile persisted values, CSRF, health reporting, and CLI output.

## Honest limitations

- IPv4 and static client addresses only.
- TCP/UDP metadata flows, not TCP byte-stream reconstruction.
- No IPv4 fragment reassembly, payload retention, TLS decryption, DPI,
  application identification, domain blocking, or security verdicts.
- DNS names are opportunistic, expiring observations—not proof of which
  application produced a connection.
- Device identity for enforcement is the configured private IPv4 address. MAC
  addresses are observational.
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
- One gateway process, in-memory live state, and no production throughput claim.
- Desired SQLite policy is distinguished from last-confirmed applied kernel
  policy. Failed reconciliation remains visible and makes enforcement health
  unhealthy until a later successful reconciliation.
- Disabling the controller does not inspect or remove a table left by an earlier
  enabled run; the UI reports kernel enforcement state as unknown.
- The local test suite cannot prove Linux privileges, routing/NAT persistence,
  nftables hook interaction, or two-VM isolation.

The repeatable acceptance procedure is in
[`docs/validation.md`](docs/validation.md); the exact completed run and its
environment-specific evidence are recorded in
[`docs/acceptance-2026-09-03.md`](docs/acceptance-2026-09-03.md).

## License

This repository's original code and documentation are available under the
[MIT License](LICENSE). Third-party dependencies retain their own licenses.
