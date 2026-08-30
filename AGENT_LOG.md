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

## 2026-08-30 — Device and flow engine

### Implemented

- Added explicit LAN attribution that orients upload/download around exactly one
  configured non-gateway client and ignores ambiguous client-to-client frames.
- Added IP/MAC device state, directional packet/IP-byte totals, rolling rates,
  protocol counts, top-destination accounting, and time-bounded DNS context.
- Added device-oriented bidirectional TCP/UDP flow keys that keep different
  clients separate even when endpoints and ports match.
- Added TCP SYN/SYN-ACK observations, FIN/RST completion, new-generation
  handling, TCP/UDP inactivity expiry, and bounded recent-flow history.

### Validation

- **Unit:** 22 tests pass, including bidirectionality, two-device isolation,
  rates, DNS expiry, TCP FIN/RST, SYN retransmission/generation, and
  protocol-specific inactivity expiry.
- **Not yet validated:** counts and lifecycle semantics have not yet been
  compared with a gateway-side tcpdump/Wireshark capture.

## 2026-08-31 — Interface, policy persistence, and controller boundary

### Implemented

- Added a background service that routes live or replayed packets through the
  shared normalizer/tracker and reports capture failure without claiming
  success.
- Added a server-rendered network, device, and flow interface with loopback-only
  configuration, health output, explicit observation labels, and CSRF-protected
  policy actions.
- Added SQLite desired-state persistence for whole-device and exact
  device/destination IPv4 restrictions.
- Added an nftables controller that inspects tables as JSON, validates persisted
  values, checks a generated transaction, and atomically replaces only its own
  `inet dcnmc` table through fixed subprocess arguments with `shell=False`.
- Added `check-config`, deterministic JSON `replay`, monitoring-only
  `serve-replay`, and live `run` CLI commands.

### Validation

- **Unit/local integration:** 40 tests pass across the CLI, configuration,
  capture/replay, tracker, service, SQLite persistence, ruleset rendering,
  failure behavior, CSRF, UI routes, and health status.
- **Static:** Python bytecode compilation and `git diff --check` pass.
- **Safety:** no `nft` command or host-network mutation was executed. Generated
  nftables syntax still requires Linux `nft --check` and privileged acceptance.

## 2026-08-31 — Reproducibility and deployment artifacts

### Implemented

- Added a deterministic 12-packet PCAP with two clients, DNS, bidirectional TCP
  closure, UDP, and identical client/remote TCP endpoints across devices.
- Replaced aspirational documentation with an honest status, explicit semantics,
  installation steps, historical lab qualification, and an exact privileged
  Linux acceptance procedure.
- Added Ubuntu 24.04 example netplan, forwarding sysctl, baseline forwarding/NAT
  tables, loopback application config, a capability-constrained systemd unit,
  and a three-version GitHub Actions unit-test matrix.
- Added artifact tests for the PCAP hash, local documentation links, deployment
  configuration, service capabilities, and absence of global nftables flushes.

### Validation

- **Unit/fixture/local integration:** 47 tests pass after adding the committed
  fixture and replay-clock regression test.
- **Browser/local integration:** monitoring-only `serve-replay` rendered the
  network, device, and reconstructed flow views; navigation and static CSS
  worked; no browser console warnings/errors were reported.
- Browser QA found and fixed historical replay snapshots incorrectly using wall
  clock time, which had expired rates and DNS context in the UI.
- **HTTP health:** fixture service reported 12 packets seen/normalized, two
  devices, three active flows, no fatal error, and enforcement unavailable.
- **Packaging:** a clean wheel build and isolated install included all templates
  and CSS; installed `check-config` and PCAP replay reported 12 packets/two
  devices.
- **Not run:** Linux live capture, systemd, netplan, forwarding/NAT, real
  nftables parsing/application, tcpdump/Wireshark comparison, VM reboot, and
  two-client enforcement remain privileged acceptance work.

## 2026-08-31 — Final adversarial review

### Issues found and fixed

- Replaced per-packet rolling-rate events with bounded one-second buckets and
  bounded per-device destination/DNS-address history.
- Rejected subnets without usable client capacity and prevented network and
  broadcast addresses from being configured or attributed as devices.
- Made replay lifecycle deterministic by expiring prior flows against PCAP
  event time rather than the Mac's wall clock.
- Kept the final TCP ACK with a just-completed flow instead of creating a
  phantom active flow for the same five-tuple.
- Serialized policy mutations and reconciliation, revalidated all persisted
  rows against the configured client subnet, and rejected malformed nftables
  table-list JSON before invoking a transaction.
- Added inbound as well as outbound drops for device/destination restrictions.
- Made a failed or unexpectedly ended live capture cause a nonzero process exit
  so the systemd restart policy can take effect.
- Separated the Flask session secret from the form CSRF token and made Ruff
  lint/format checks reproducible in local instructions and CI.

### Final local evidence

- **Static/unit/fixture:** Ruff check and format verification, 57 unit and local
  integration tests, Python bytecode compilation, and `git diff main --check`
  pass.
- **Replay:** the committed fixture reports 12 packets, two devices, and three
  active flows at the fixture clock with no normalization or capture error.
- **Packaging:** a wheel rebuilt from the final tree includes application code,
  templates, and CSS; forced installation into an isolated temporary virtual
  environment passed `check-config` and replayed 12 packets/two devices.
- **Safety:** no live capture, `nft`, `sudo`, route/interface change, firewall
  change, or persistent host change was performed during final review.

### Claims still awaiting privileged evidence

Linux AF_PACKET capture and capabilities, generated nftables syntax/hook
behavior, systemd sandbox behavior, forwarding/NAT and reboot persistence,
two-client isolation, enforcement behavior, and exact tcpdump/tshark packet and
`ip.len` comparisons remain unvalidated. The commands and acceptance thresholds
for every item are in `docs/validation.md`.

## 2026-08-31 — Independent-review remediation

### Findings remediated

- **BLOCKER — TCP connection generations:** bare initiating SYNs from either
  endpoint now start a new generation after a completed or incompatible active
  generation. Unanswered retransmissions and simultaneous-open SYNs remain in
  the compatible active generation.
- **BLOCKER — nftables ownership:** `inet dcnmc` now carries the exact
  `managed-by-dcnmc-v1` table comment. Reconciliation accepts an existing table
  only when both that marker and a positive kernel handle are present, then
  deletes the verified handle in the checked transaction. A same-named
  unmarked collision stops reconciliation before either transaction command.
- **IMPORTANT — strict configuration:** unknown sections/keys, non-RFC1918
  subnets, unusable client capacity, incompatible TCP timeouts, non-finite
  numeric timeouts, and relative state paths are rejected. `check-config`
  prints the effective nftables enforcement state.
- **IMPORTANT — desired/applied policy:** desired SQLite rows and
  last-confirmed applied state are separate. Nonzero nft exits, `OSError`, and
  timeouts preserve the desired and prior applied states, retain an error,
  suppress success labels, and make enabled-enforcement health return 503.
  Disabled enforcement explicitly reports kernel state unknown and neither
  inspects nor removes a possibly stale table.
- **IMPORTANT — outer transport boundary:** only transport and DNS directly
  carried by the selected outer IPv4 packet are normalized; IP-in-IP and GRE
  inner layers cannot become outer flows or DNS context.
- **IMPORTANT — replay event time:** every normalized packet advances the
  replay clock, including packets ignored for device attribution, so expiry and
  `generated_at` share the same final event timestamp.
- **IMPORTANT — DNS direction:** only received DNS responses contribute device
  context; client-originated responses and outbound mDNS announcements do not.
- **MINOR contracts:** configuration enforces usable non-gateway client
  capacity, internal and limited broadcast destination rejection, an absolute
  persistent database path, RFC1918 subnet scope, and closing-timeout ordering.

### Regression and final local evidence

- **Unit/fixture/local integration:** all 78 tests pass. New regressions cover
  client- and remote-initiated reconnects, incompatible active generations,
  unowned nft table collision, missing table handle, runner exception/timeout,
  preserved last-confirmed state, UI/health failure reporting, IP-in-IP, GRE,
  ignored `t=100`/`t=200` replay tail, outbound DNS response, strict keys, and
  the tightened configuration/policy contracts.
- **Adversarial rerun:** 19 named reproducer tests pass independently of the
  broad suite. `check-config` reports `nftables enforcement enabled` for the
  example configuration.
- **Static/package:** Ruff check and format verification pass for the complete
  tree; Python bytecode compilation, dependency consistency, and
  `git diff --check` pass. A wheel rebuilt from the remediated tree contains all
  Python modules, templates, and CSS.
- **Safety:** no live capture, `nft`, `sudo`, systemd, route, interface, or
  firewall command was run. No Linux/VM acceptance was attempted.

### Residual risks introduced or made explicit

- An unmarked table created by an earlier development version now causes a safe
  startup failure and requires an administrator-reviewed migration.
- The ownership comment and handle behavior, generated nft syntax, and systemd
  capability boundary remain unit-tested only until the documented Ubuntu VM
  acceptance is performed.
- Applied state is last-confirmed in-process state, not continuous drift
  detection; an external table edit can make it stale until reconciliation or
  restart.
- Strict validation intentionally rejects previously tolerated typoed,
  non-RFC1918, relative-path, or inconsistent configurations.
