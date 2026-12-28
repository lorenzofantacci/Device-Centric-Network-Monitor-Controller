# DCNMC — Device-Centric Network Monitor & Controller

Monitor and restrict per-device traffic on a Linux gateway.

DCNMC captures LAN traffic before NAT—where per-client addresses and MAC
identities are still intact—attributes flows to persistent logical devices
across DHCP lease changes, and applies restrictions through an
application-owned nftables table. One Python service with a loopback-only web
UI, plus an optional macOS desktop app.

![Network map](docs/images/network-map.png)

| Traffic analysis | Device detail |
| --- | --- |
| ![Traffic analysis](docs/images/traffic.png) | ![Device detail](docs/images/device-detail.png) |

Screenshots show the built-in replay mode with synthetic TEST-NET traffic.

## Features

- Capture on the LAN (`AF_PACKET`) or replay a PCAP through the same pipeline
- Device identities anchored to MAC addresses, fed by dnsmasq leases, with
  address and hostname history
- Bidirectional TCP/UDP flows with directional packet and IP-byte accounting
- Optional pinned nDPI 5.0 classification — evidence only, never drives policy
- Per-device blocks and exact destination restrictions; device groups,
  bandwidth caps, quarantine and scheduled rules
- Per-device IPv4/IPv6 bandwidth shaping (HTB/IFB) that preserves an existing
  root queue
- Bounded traffic analytics and security observations
- Loopback-only web UI with optional operator login
- macOS desktop app for gateway lifecycle, SSH tunnelling and diagnostics

## Architecture

```text
dnsmasq leases -------------------> persistent identity/address observations
Client A/B -> gateway LAN -> capture -> normalization -> attribution
                                            |            |
                                            v            v
                                  flow/device aggregation -> web UI

UI policy action -> SQLite desired state -> checked nft transaction
                                        -> inet dcnmc FORWARD rules

gateway FORWARD -> NAT/WAN -> Internet
```

Exact semantics: [docs/architecture.md](docs/architecture.md).

## Quick start (no gateway required)

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
dcnmc check-config --config config.example.toml
dcnmc serve-replay --config config.example.toml \
  --pcap tests/fixtures/reference.pcap
```

Open `http://127.0.0.1:8080`. Replay mode is monitoring-only: enforcement is
disabled, and the committed PCAP contains synthetic TEST-NET traffic for two
clients.

## Linux gateway

The supported target is Ubuntu 26.04 LTS ARM64 (the CI also builds and runs
the native suite on x86-64 Ubuntu 24.04), with one DHCP WAN interface, one LAN
interface, and dnsmasq for DHCP/DNS. The service runs with `CAP_NET_RAW` and
`CAP_NET_ADMIN` and reconciles only its own `inet dcnmc` nftables table —
unrelated rules are never touched. See
[docs/installation.md](docs/installation.md); review the `deploy/` examples
against your interfaces before use.

## macOS desktop app

`DCNMC.app` manages an existing Ubuntu gateway VM: VMware Fusion lifecycle,
SSH control-master tunnelling, gateway checks, connections and diagnostics,
plus the same dashboard in a native window. Build and install instructions are
in [desktop/README.md](desktop/README.md). The Apple Virtualization and QEMU
lab modes are experimental.

## Performance

Each row below comes from an independent experiment; environments and workloads
are not combined:

| Metric | Result | Evidence kind |
| --- | --- | --- |
| Management snapshot (100 devices, 2k flows) | 43.4 ms → 5.9 ms (−86%) | isolated local synthetic benchmark |
| Tracker write path (SQLite, 30k packets) | 52,345 → 83,772 pkt/s (+60%) | isolated local synthetic benchmark |
| Capture & SQLite contention (14k small pkt/s, 8 MiB buffer) | 4,221/84,038 → 0/84,040 drops; 5,360/60,040 → 0/60,046 under 3.2 s SQLite lock; 6.64 s → 1.04 s capture-thread CPU (−84%) | privileged Linux lab benchmark |
| Sustained capture on a veth pair (1,228 B packets) | 6,000 pkt/s with 0/48,000 socket drops (saturates at 12,000 pkt/s) | isolated Linux measurement |
| Physical gateway capture at 180 Mb/s (LAN-only TCP) | 0/326,161 kernel drops; 41.6% of one vCPU; ~108 MiB RSS (110,844 KiB) | physical gateway measurement |

Measurements, methods and their limits are recorded in
[docs/engineering-report.md](docs/engineering-report.md).

## Validation status

| Scope | Status | Evidence |
| --- | --- | --- |
| Synthetic PCAP replay demo | Verified | `tests/fixtures/reference.pcap` (12 packets, TEST-NET only) |
| Automated CI regression | Passing on push | Python 3.11–3.13, JS UI, desktop Python, macOS Swift, Ubuntu native nDPI 5.0 |
| Virtualised Linux lab (IPv4/IPv6, HTB/IFB shaping, nDPI) | Validated | Privileged namespace & disposable ARM64 overlay tests (§13–§14 of engineering report) |
| Physical Ubuntu ARM64 IPv4 gateway | Validated (single-gateway) | USB WAN/LAN forwarding, DHCP transitions, nftables drop counters, nDPI 5.0 (`docs/acceptance-*.md`, engineering report) |
| Experimental macOS QEMU / Apple Virtualization lab | Experimental | No physical USB adapter passthrough; lab-only |

## Documentation

| Document | Contents |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | attribution, flow, expiry, accounting and control semantics |
| [docs/installation.md](docs/installation.md) | gateway install, systemd, deploy/ examples |
| [docs/observability.md](docs/observability.md) | dashboard, analytics, operator policy, shaping, IPv6 |
| [docs/ndpi.md](docs/ndpi.md) | pinned nDPI dependency, privacy boundaries, acceptance |
| [docs/validation.md](docs/validation.md) | repeatable acceptance procedure |
| [docs/engineering-report.md](docs/engineering-report.md) | independent audit, fixes, benchmarks, deployment records |
| [docs/gateway-deployment.md](docs/gateway-deployment.md) | reversible upgrade/rollback procedure |
| [docs/physical-deployment.md](docs/physical-deployment.md) | proven physical topology |
| [SECURITY.md](SECURITY.md) | security model, trust boundaries, vulnerability reporting |
| `docs/acceptance-*.md` | per-release privileged acceptance records |

## Limitations

- IPv4 is the production datapath; IPv6 observation and optional MAC-based
  enforcement are lab-validated only.
- Flow metadata only: no payload retention, stream reassembly, or TLS
  inspection.
- DNS names and nDPI labels are observations, not proof of which application
  opened a connection.
- MAC randomization intentionally appears as a new device; DHCP and NDP
  evidence is unauthenticated.
- One process per gateway; no production throughput claim.
- The desktop QEMU/Apple Virtualization lab modes cannot attach physical USB
  adapters.

## Tests

```sh
ruff check src tests tools
ruff format --check src tests tools
python -m unittest discover -s tests
python -m unittest discover -s desktop/Tests -p "test_*.py"
python -m unittest discover -s desktop/experimental/tests -p "test_*.py"
node --test tests/live_status.test.js tests/network_layout.test.js
swift run --package-path desktop DesktopCoreTests   # macOS 14+
```

CI runs the Python regression, desktop gateway-probe, and experimental appliance
seed suites across Python 3.11–3.13 on Linux, the JavaScript UI tests on Node.js
22, `DesktopCoreTests` on macOS, and a native Linux job that builds the pinned
nDPI 5.0 dependency from source. Privileged Linux gateway acceptance (including
`desktop/qemu/tests/shaping_acceptance.py` and the live checks in
[docs/validation.md](docs/validation.md)) requires root network namespaces or
physical gateway hardware and is run separately from CI.

## License

Original code and documentation: [MIT](LICENSE). The optional classifier links
LGPL-3.0-or-later nDPI components at build time; nothing is vendored. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
