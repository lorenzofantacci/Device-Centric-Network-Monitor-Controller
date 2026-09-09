# Agent implementation log

This chronological log distinguishes local repository evidence from privileged
Linux gateway evidence. The latest privileged result is recorded in the final
dated section and `docs/acceptance-2026-09-03.md`.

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

## 2026-08-31 — Second independent-review remediation

### Findings remediated

- **BLOCKER — nftables ownership TOCTOU:** generated transactions now use
  explicit `create table inet dcnmc` before adding any application objects. A
  same-named table present before inspection is rejected by the ownership
  check. A table introduced after inspection/check makes explicit creation fail
  and nft atomically rolls back the batch. Existing marker-and-handle-verified
  tables remain supported through handle deletion and explicit recreation in
  one transaction.
- **IMPORTANT — TCP SYN retransmissions:** normalized TCP metadata now includes
  sequence and acknowledgment numbers. Each flow retains the first bare-SYN
  sequence per direction. Identical initiating SYN retransmissions remain in
  their generation after SYN-ACK, SYN-ACK retransmissions remain in place, a
  different bare-SYN sequence is incompatible with the active generation, and
  completed-generation reconnect behavior is preserved in both directions.
- **IMPORTANT — actual outer IPv4:** capture admission and normalization now
  require IPv4 to be the Ethernet frame's direct network-layer payload (or the
  packet itself). Recursive Scapy membership/indexing is not used to admit an
  IPv4 layer nested inside outer IPv6. Direct transport and DNS requirements
  remain unchanged for admitted outer IPv4.
- **IMPORTANT — monotonic event time:** event-time replay performs expiry and
  processing under one tracker lock. A timestamp older than the current event
  clock is counted as ignored and cannot change counters, rates, flows,
  destinations, or DNS context. Timestamp zero uses an explicit `None` check
  and remains a valid replay `generated_at` value.
- **IMPORTANT — enforceable destinations:** gateway and all other configured
  internal-subnet addresses are rejected with an explicit explanation that v1
  destination policies support only traffic traversing the forward hook.
- **MINOR — input/failure edges:** interface validation rejects `.`, `..`, `:`,
  `/`, whitespace, and names longer than 15 characters. Dedicated tests inject
  `OSError` and timeout failures during the actual apply command rather than
  only during inspection/check.

### Regression and final local evidence

- **Unit/fixture/local integration:** all 89 tests pass. Eleven permanent tests
  were added or materially expanded for the second review: the between-check
  and apply collision, client/remote original-SYN retransmission after SYN-ACK,
  bidirectional SYN-ACK retransmission, outer IPv6 containing inner IPv4 TCP and
  UDP, live admission at the same boundary, `100 -> 200 -> 150` replay, stale
  DNS, timestamp zero, Linux-incompatible interface names, forwarded-only
  destinations, and apply-stage runner exceptions/timeouts.
- **Adversarial rerun:** 31 named cases spanning both independent reviews pass
  separately from the broad suite. The example `check-config` output still
  reports effective nftables enforcement as enabled.
- **Static/package:** Ruff check and format verification, Python bytecode
  compilation, dependency consistency, `git diff --check`, and a clean wheel
  build all pass. The wheel contains every application module, template, and
  stylesheet.
- **Safety:** no live capture, `nft`, `sudo`, systemd, route, interface, or
  firewall command was run. No Linux/VM acceptance was attempted.

### New or clarified risks

- Explicit `create` and nft batch rollback semantics are exercised by a
  stateful adversarial runner but still require the documented real-nft Ubuntu
  acceptance before being called privileged Linux evidence.
- The conservative monotonic-time rule drops late packets from lifetime
  accounting as well as time-based state. PCAPs must therefore be ordered when
  exact packet/byte comparison is required; dropped late packets are reflected
  in `packets_ignored`.
- A genuine active-generation reconnect that deliberately reuses the exact
  initial sequence and five-tuple is indistinguishable from a retransmission
  without full TCP state/conntrack. The minimal v1 conservatively keeps it in
  the current generation until completion or timeout.
- Same-subnet destination controls are intentionally unavailable because that
  traffic normally bypasses the gateway's forward hook.

## 2026-08-31 — Live-time and VLAN review remediation

### Findings remediated

- **IMPORTANT — live backward timestamps:** tracker processing now receives an
  explicit event-time-mode choice from the service. Deterministic replay still
  rejects a packet older than its logical clock. Live mode instead processes
  such a packet at the current logical timestamp, preserving packet/byte and
  flow accounting without moving rates, ages, destinations, or expiry
  backward. DNS answers from a regressed live timestamp are deliberately not
  learned, so older optional context cannot replace newer context.
- **IMPORTANT — VLAN-tagged outer IPv4:** the outer-layer selector now traverses
  only directly nested Ethernet `Dot1Q` and `Dot1AD` headers before requiring
  IPv4. Single-tag TCP/UDP and stacked VLAN IPv4 are supported by both
  normalization and the shared live-admission predicate. The selector still
  refuses to traverse IPv6, GRE, IP-in-IP, or any other network-layer protocol.

### Regression and final local evidence

- **Unit/fixture/local integration:** all 92 tests pass. New permanent tests are
  `test_live_mode_processes_backward_timestamp_without_losing_traffic`,
  `test_live_backward_dns_packet_is_counted_without_replacing_context`, and
  `test_normalizes_ipv4_through_ethernet_vlan_headers`; the last covers one-tag
  TCP, one-tag UDP, and stacked `Dot1AD`/`Dot1Q` UDP. The live-admission test was
  expanded to admit a VLAN packet while rejecting outer IPv6.
- **Adversarial rerun:** 34 named cases spanning all three reviews pass,
  including replay `100 -> 200 -> 150`, replay DNS/expiry, timestamp zero,
  VLAN, outer IPv6, GRE, IP-in-IP, TCP generation, nft ownership races, policy
  state failures, and strict validation.
- **Static:** Ruff check and format verification, Python bytecode compilation,
  dependency consistency, and `git diff --check` pass.
- **Safety:** no live capture, `nft`, `sudo`, systemd, route, interface, or
  firewall command was run. No Linux/VM acceptance was attempted.

### Remaining semantic limits

- A regressed live packet is observable traffic but its true ordering relative
  to already processed flow flags cannot be recovered. v1 counts it in the
  current logical instant; this is conservative for timeouts and accounting but
  is not TCP reordering reconstruction.
- VLAN behavior is locally covered with serialized Scapy frames and the shared
  live-admission predicate. Physical/NIC offload and Linux capture presentation
  remain part of the intentionally deferred gateway acceptance.

## 2026-09-03 — Privileged Ubuntu 26.04 ARM acceptance

### Outcome

- **RELEASE VERDICT: PASS.** Commit
  `6b5185d088a0c1d5bbecd2dda794c38238e1937c` passed the complete three-VM
  privileged acceptance matrix. Detailed evidence is in
  `docs/acceptance-2026-09-03.md`.
- Actual gateway topology was WAN `enp2s0`/`172.16.211.129`, LAN
  `enp26s0`/`10.0.10.1`, clients `10.0.10.11` and `10.0.10.12`, with one client
  default route through the gateway and IPv4 forwarding enabled.
- Clean package/systemd installation, dynamic-user capabilities, live
  AF_PACKET capture, exact per-direction tshark accounting, NAT, both policy
  modes, restart reconciliation, desired/applied failure reporting, collision
  refusal, full three-VM reboot recovery, loopback-only UI, and final cleanup
  all passed.
- The pre-existing `table ip nat` was preserved through every application
  action, deliberate collision, service restart, and gateway reboot.

### Defect found and fixed

- Ubuntu 26.04's tshark AppArmor profile rejected tcpdump-owned `/tmp` PCAPs
  despite mode 0644. Byte-identical operator-owned copies were readable and
  produced exact agreement. `docs/validation.md` now changes ownership only on
  the two known temporary evidence files before tshark, and an artifact test
  preserves that instruction.

### Final evidence

- The ordered 194-packet LAN PCAP replayed with 194 normalized packets, zero
  errors, and zero ignored packets. Application and tshark matched exactly for
  Client A upload/download (52/7,826 and 48/7,987) and Client B
  upload/download (49/7,667 and 45/7,732).
- Device-block and pair-block counters, independent captures, and client
  behavior agreed. An unowned collision table was unchanged at SHA-256
  `84bd10fa810f4dae42158599b870e2d0e4df13287a420ce1b00c1db9048f984e`
  across failed startup.
- All three VMs received soft/graceful reboots and returned with distinct boot
  IDs, persistent routes/NAT, healthy services, empty policy sets, and working
  independent TCP/UDP/ICMP connectivity.

## 2026-09-03 — v1.0.0 release preparation

### Release metadata and documentation

- Changed the authoritative project and runtime versions from `1.0.0.dev0` to
  `1.0.0` and added an artifact regression that keeps them equal.
- Added the repository MIT license, SPDX package license metadata, and wheel
  license-file declaration. Third-party dependency licenses remain separate.
- Reconciled the README and lab topology with the completed dated Ubuntu
  acceptance without expanding its claims. Earlier log entries remain as a
  chronological record of what was pending at those milestones.

### Safe local release evidence

- **Unit/fixture/local integration:** all 94 tests pass.
- **Static:** Ruff lint and format verification pass for `src`, `tests`, and
  `tools`; Python bytecode compilation, dependency consistency, and
  `git diff --check` pass.
- **Configuration/replay:** the example configuration validates with effective
  nftables enforcement enabled. The deterministic fixture reports 12 packets
  seen/normalized, two devices, three active flows, zero errors, and zero
  ignored packets.
- **Packaging:** a clean wheel build produced
  `device_centric_network_monitor-1.0.0-py3-none-any.whl` with SHA-256
  `3f2f3ca2615d0df232441e58869cddac9eb291a167634f865164108b02baf915`.
  Core Metadata reports version `1.0.0` and `License-Expression: MIT`; the wheel
  contains `licenses/LICENSE`. An isolated Python 3.12 installation reports
  both distribution and runtime version `1.0.0`.
- **Gateway state:** no VM install was attempted because replacing the package
  would alter the already accepted gateway state. No privileged acceptance was
  repeated, and no live capture, nftables, systemd, route, interface, or
  firewall command was run.

## 2026-09-05 — v1.1 device identity and DHCP-aware address history

### Decisions and implementation

- Added an additive SQLite identity schema separating logical devices, observed
  MACs, temporal client addresses, and DHCP hostname observations. Existing v1
  policy tables are never dropped, rewritten, or guessed into device identity.
- Treats a valid LAN MAC as the strongest local identity observation, not a
  permanent global identifier. Invalid/missing packet MACs retain address
  evidence without crashing capture. The same IP can belong to different MAC
  identities at different times.
- Added strict optional dnsmasq lease-file configuration and a read-only polling
  worker. The parser handles `*` hostnames, infinite and expiring leases,
  malformed/out-of-scope rows, duplicate updates, hostname appearance, and
  active-DHCP precedence over late packets from an old address.
- Kept packet/flow reconstruction intact. Flow keys now include logical device
  ID and the original observed client IP, allowing device totals and current
  views to span an address transition without rewriting packet evidence.
- Added logical device and logical device/destination desired-policy tables.
  Reconciliation resolves current IPs through the existing checked, atomic,
  ownership-safe nftables controller. Address changes move effective policy;
  failed moves retain the existing desired/applied error distinction. Legacy v1
  exact-IP policy remains enforced and a UI unblock removes a matching current
  legacy row to avoid a hidden surviving restriction.
- Updated the server-rendered UI with stable logical routes, display name,
  current/previous IPs, MAC, observed DHCP hostname/history, temporal address
  evidence, and each flow's original client IP.
- Added the physical USB-WAN/USB-LAN/COVR bridge topology, a dnsmasq drop-in,
  physical netplan/nft examples, installation/permission guidance, and exact
  v1.1 manual acceptance steps. OUI/vendor data and nDPI remain deferred.
- Bumped package/runtime version to `1.1.0`. No runtime dependency was added.

### Local evidence

- **Unit/fixture/local integration:** all 112 tests pass, including same-MAC IP
  change, idempotent lease polling, hostname appearance, IP reuse by a new MAC,
  expiry, malformed rows, additive v1 database migration/reopen, logical UI
  de-duplication, cross-address flow evidence, DHCP worker status, health
  failure reporting, logical block/destination following, and legacy-policy
  unblock behavior.
- **Static/config/replay:** Ruff lint/format, Python bytecode compilation,
  `git diff --check`, strict physical example configuration validation, and the
  committed 12-packet replay pass. Replay still reports two logical devices,
  three active flows, zero normalization errors, and zero ignored packets.
- **Packaging environment:** package metadata and artifact tests pass at version
  `1.1.0`. A wheel was not rebuilt because this existing local virtual
  environment lacks the declared build frontend/backend; installing build
  tooling was not treated as product dependency churn.
- **Safety:** no live capture, `nft`, `sudo`, systemd, route, interface,
  firewall, dnsmasq, VMware, or Mac host networking command was run.

### External validation status

- This validation was outstanding at the implementation checkpoint and was
  subsequently completed successfully on the real Ubuntu gateway. The release
  evidence is recorded in `docs/acceptance-v1.1.0.md`.

## 2026-09-08 — v1.1.0 release finalization

- Recorded the supplied privileged physical identity acceptance without
  inferring a run timestamp or retaining the handset's raw private MAC. The
  additive migration, constrained DynamicUser service, live dnsmasq lease
  access, three-address identity continuity, UI/history and original-flow-IP
  evidence, block movement, unblock recovery, restart persistence, and DHCP
  cleanup are marked passed in `docs/acceptance-v1.1.0.md`.
- Updated the README, repeatable validation guide, physical deployment record,
  and prior milestone status so none presents v1.1 physical identity validation
  as outstanding. No product code, networking configuration, or nftables
  architecture changed.
- **Unit/fixture/local integration:** `PYTHONPATH=src .venv/bin/python -m
  unittest discover -s tests -v` passed all 112 tests.
- **Static and compile:** `.venv/bin/ruff check src tests tools`,
  `.venv/bin/ruff format --check src tests tools`, `PYTHONPATH=src
  .venv/bin/python -m compileall -q src tests tools`, and `git diff --check`
  passed. Ruff reported 23 files already formatted.
- **Configuration:** both `config.example.toml` and `deploy/config.toml` passed
  `dcnmc check-config` with the current source selected through `PYTHONPATH=src`.
- **Fixture/PCAP replay:** the reference replay completed with 12 packets, two
  logical devices, three active flows, zero normalization errors, and zero
  ignored packets. Its SHA-256 remained
  `3c9d87fb242880f3db8b204f8240728aeed24def77827473c3de29ae96d41678`.
- **Packaging:** installed the standard `build` frontend and the declared
  `setuptools>=77` backend only in a temporary build environment, then built
  `dist/device_centric_network_monitor-1.1.0-py3-none-any.whl`. SHA-256:
  `ef5855a55c0dd057cde16b069bb173520f0b116f496bbd13a8ca4897026a7128`.
  Archive integrity passed; metadata reports version `1.1.0`, Python `>=3.11`,
  MIT, and a pure-Python `py3-none-any` wheel. An isolated install with declared
  runtime dependencies reported no broken requirements, exposed version
  `1.1.0`, included all four templates and the stylesheet, and passed installed
  `check-config` plus the reference PCAP replay.

## 2026-09-08 — v1.2 classification/history implementation

- Confirmed clean `main` and `origin/main` at c29c706; annotated tags peel to
  the requested v1.1.0 c29c706 and v1.0.0 5b89649. Created the explicitly named
  `v1.2-ndpi` branch. No merge, push or release tag.
- User's milestone supersedes original v1 exclusions for DPI and history.
  Reviewed packet/capture, canonical flow generations, identity/policy stores,
  service threading, CLI, templates, strict config and systemd before editing.
- Upstream research found Ubuntu 26.04 ARM64 package 4.2-2.1build2, nDPI 6.0
  licensing changes, and nDPI 5.0's public explicit classification-state API.
  Selected 5.0 commit 375f99ef9fb4999d778b57bbeece171b3fa9fba6, LGPL-3.0-or-later
  library/header grants; original MIT C shim dynamically links the external
  library. No upstream implementation is vendored. Notices/license texts and
  reproducible build scripts are included; wheel remains native-independent.
- Classifier calls are localized; tracker owns all canonical lifecycle events.
  Native structs remain opaque to Python. Added bounds, ABI checks, metadata
  suppression, error redaction, explicit unhealthy degradation and cleanup.
  Replay EOF frees native states while preserving the existing last-packet
  active-flow semantics. No packet bytes enter normalized/flow/history models.
- Added bounded SQLite completed summaries with per-session upserts. Late TCP
  teardown packets update one persisted row. Existing v1.1 identity/policy
  tables are untouched. Active DNS keeps its existing expiry semantics; completed
  evidence snapshots preserve the last packet-correlated answer and timestamp.
- Device UI displays separate DNS/nDPI evidence, current active protocol/app
  aggregates and persistent recent summaries. No classification-derived policy.
- Added strict classification/history configuration and detailed upgrade,
  rollback, license, privacy, retention and acceptance documentation. Package
  is 1.2.0.dev0. Systemd gains LimitCORE=0 without wider permissions.
- **Unit/fixture/local integration:** 123 tests passed with 2 native tests
  pending the real library build (125 discovered). Existing 112 tests preserved;
  new tests cover classifier lifecycle/failure, history migration/retention,
  original flow IP across identity changes, policy preservation, and evidence UI.
  Ruff checks passed. Initial test invocation accidentally imported a stale
  installed v1.0 package; discarded as evidence and reran with PYTHONPATH=src.
  Existing virtualenv file imports stalled; a fresh temporary environment with
  declared dependencies runs the suite. No host network configuration changed.
- **Gateway read-only inspection:** SSH nmc-gateway reachable; Ubuntu 26.04 LTS
  aarch64, service active, health ok, physical WAN default via 192.168.70.1 on
  enxc8a362bdedc6; LAN 10.0.10.0/24 on enx6c1ff7eb5071; management enp2s0 has no
  Internet default. Native package absent. Gateway table names `ip nat` and
  `inet dcnmc` observed. No native/live v1.2 claim follows from these checks.
- Approval review rejected a full config dump; used selected non-secret service
  metadata instead. Review separately rejected gateway backup/package changes
  despite the pasted authorization, so requested explicit confirmation and
  continued local work. No gateway mutation has occurred at this checkpoint.

### v1.2 local native validation completion

- Built the real pinned nDPI library on macOS ARM64 using temporary GNU build
  tools. Tested library revision `5.0.0-1-375f99e`, native struct size 1,208
  bytes. No native code bundled in the wheel and no Mac networking changed.
- **Fixture/PCAP replay:** native HTTP and DNS classified at confidence DPI;
  synthetic high-port UDP stayed Unknown. Repeated snapshots matched exactly;
  native states reached zero at EOF. Upstream `ndpiReader -d -v 2` agreed on
  names, while tcpdump independently confirmed the controlled packet sequence.
  Reader frame bytes exceed DCNMC IPv4 bytes by exactly 14 bytes per packet.
- **Unit/local integration:** all 128 tests pass including four real-native
  tests, 1,000 short-flow allocation/finalization cycles, real native history
  reopen/no-payload checks, serialization-failure accounting, and all v1.1
  regressions. Ruff, formatting, compileall, reference replay and both configs
  pass. Actual library test caught/fixed a signedness warning; reader help
  confirmed `-d` (not `-G`) disables guesses.
- Reviewed the diff/new modules directly: preserved active DNS expiry,
  eliminated disabled classifier serialization work, protected accounting from
  transient-byte conversion failure, cleaned replay-error native resources,
  and refused resource teardown if service workers have not stopped.
- Built/inspected wheel and source archive; installed wheel into a separate
  target directory and ran real-native replay. Required licenses/templates and
  rebuild fixtures included; native libraries absent from wheel. Original MIT
  source and external LGPL-3.0-or-later library remain separate.
- See `docs/acceptance-v1.2-development.md` for exact evidence and remaining
  gateway checks. Ubuntu deployment, systemd library access, physical traffic,
  migration/restart on the real DB and gateway control regression remain
  pending explicit confirmation after the automatic approval rejection.

### 2026-09-08–09 — v1.2 authorized Ubuntu gateway acceptance

- The user's explicit gateway authorization superseded the earlier approval
  checkpoint. Preserved runnable v1.1 source/venv, config/unit/drop-ins,
  dnsmasq config, online and stopped-writer SQLite backups, packages/routes/
  nftables/health in `/var/backups/dcnmc-v1.2/20260908T174653Z` before deployment.
- **Privileged Linux gateway validation:** installed pinned nDPI 5.0 commit
  `375f99ef9fb4999d778b57bbeece171b3fa9fba6`, reporting
  `5.0.0-1-375f99e`, under `/opt/dcnmc/ndpi` on Ubuntu 26.04 ARM64.
  Added 48 build/development packages and updated libbz2; git, Python venv and
  tshark were already present. Exact delta retained privately. Existing service
  sandbox works; added only `LimitCORE=0`. No Mac/AP/router/topology changes.
- Deployed wheel/source from `00eb4e7` without Python dependency changes.
  **Unit/fixture/local integration on Ubuntu:** 128 tests passed, no skips,
  native-enabled, plus Ruff lint/format. Real nDPI synthetic HTTP/DNS/Unknown
  fixture and upstream reader comparison passed again on ARM64 Linux.
- Actual additive migration retained all original identity/address/hostname
  evidence and four empty policy tables. The additional live device has a new
  MAC absent from the backup, not a lost/replaced original identity. All 2,379
  completed rows survived a graceful production restart identically. A logical
  destination policy survived restart at the phone's current DHCP IP and was
  removed afterward. Historical detail HTTP rendering passed after restart.
- Real TLS/Apple, TLS/Dropbox, DNS, QUIC/Apple/iCloud/Instagram and generic QUIC
  appeared alongside honest Unknown results. DNS/native evidence remained
  separate. Pre-restart service normalized 303,654 packets with no errors,
  classifier failures/capacity skips or automatic restarts.
- **Privileged isolated Linux kernel controls:** exact destination and whole
  device blocking, unblock, SQLite reopen, controlled lease `.11 -> .12`,
  foreign-table rejection and unrelated-table preservation all passed.
  This was an isolated lease observation, not a physical DHCP negotiation.
- **Privileged physical controls:** current phone `10.0.10.142`, logical ID 1;
  LAN/WAN matching before/block/after was 91/91, 907/0, 564/564 packets.
  nft drop counters increased 1,002 during block; replies resumed after unblock.
  Used spontaneous traffic; no human-confirmed YouTube claim. All temporary
  policies removed; NAT structure/handles and default route preserved.
- **Physical PCAP + replay/local integration:** 5,961 packets, no tcpdump drops;
  protocol-group counts for 93 TCP/UDP flows agree with pinned ndpiReader. Reader's
  five extra ICMP flow groups are outside DCNMC's flow reconstruction scope.
  Discovered 46 backwards timestamps in the physical PCAP: existing event-time
  replay skips these, while live processing retains them with clock clamping.
  Independent tshark totals match each mode exactly. No application fix needed.
- Corrected acceptance-helper assumptions (policy timestamp columns, tshark
  outer/quoted fields and protected file access, event-time filtering, native
  constructor arguments). Recorded the limitations rather than hiding the
  intermediate mismatches. No implementation code was changed in acceptance.
- Final health good: 28,304 post-restart packets, zero normalization/classifier
  errors/capacity skips, storage healthy, enforcement synchronized, no service
  journal warnings in the deployment interval. All 2,950 history rows matched
  explicit metadata/classification schemas; SQLite integrity OK, no BLOB
  columns. Removed private live/control PCAPs and verbose live reader output;
  retained minimal evidence and executed helpers in the root-only backup.
- Rollback preflight verified runnable v1.1 dependencies/config and intact DBs,
  source/unit backups and script guards. Full restoration was not executed;
  rollback returns to cutover state. No performance-scale/long-retention soak
  or encrypted-app ground-truth claim. Ready for release finalization with
  these recorded limits; no further physical action needed, no merge/tag.
- Added `docs/acceptance-v1.2-gateway.md`; linked current evidence from README,
  nDPI, installation, validation and physical-deployment docs; marked the older
  development acceptance checkpoint as historical. Documentation-only commit.

## 2026-09-09 — v1.2.0 release finalization

- Inspected the complete v1.1.0-to-v1.2 diff and performed the requested final
  focused release review. No feature, flow, identity, persistence, policy or UI
  architecture change was made. Set package/runtime/test metadata exactly to
  `1.2.0` and clarified observed facts, DNS evidence, nDPI evidence, inference,
  active state and persisted completed history.
- Audited fresh installation and v1.1-to-v1.2 upgrade documentation. Added the
  verified wheel path, pinned native staging steps, additive migration/rollback
  boundaries, and a host-specific simulate-before-remove dependency-cleanup
  procedure. Existing one-time accepted deployment helpers remain records, not
  generic installers.
- **Ubuntu package audit, read-only:** categorized six direct build-only inputs
  and 42 transitive build/development additions. `ldd` showed that the service
  adapter and pinned `libndpi.so.5` require no package from that 48-package
  delta; the external libraries resolve only the sibling nDPI library plus
  pre-existing libc/libm. The reference reader additionally uses pre-existing
  system runtime libraries. Apt's dry-run proposed 23 removable development
  packages. Removed none. Service remained active/healthy with nDPI
  `5.0.0-1-375f99e`; no gateway state was changed.
- **Unit/fixture/local integration and native macOS:** a fresh temporary Python
  3.12 environment passed all 128 tests with zero skips, including four tests
  against the real pinned adapter. Ruff lint and formatting (29 files),
  compileall, both strict configs, Markdown links, `git diff --check`, the
  12-packet deterministic reference replay and separate real-native tests all
  passed.
- Built the final wheel from clean commit `e3e332c`. Wheel
  `device_centric_network_monitor-1.2.0-py3-none-any.whl`, SHA-256
  `46ca1ea56308e78bfb73ee190559f52c7ab3a69a37eb0ee5c8b0f683f5b62d8b`.
  Metadata reports 1.2.0, Python >=3.11, MIT and the two expected runtime
  requirements. All 27 archive members passed integrity; required UI/license
  resources are present and no native library/upstream nDPI source is bundled.
- The final source archive has SHA-256
  `a9a3bd0b33217b5679c4138e0bf12084a65609f60437ec1cb3f13f0532a8fc56`;
  it contains the original MIT shim/build instructions/notices but no upstream
  nDPI tree or native binary.
- Installed the exact wheel with declared dependencies into a separate virtual
  environment. `pip check`, distribution/runtime version, installed-file origin,
  strict config and reference replay passed. Controlled installed-wheel native
  replay produced HTTP/DNS/Unknown with separate DNS context, exact nDPI version,
  zero failures and zero native states.
- Audited tracked content: only the stable synthetic reference PCAP is tracked;
  no private capture, credentials, host-user absolute path, backup/editor file,
  build output, native binary or temporary build junk is tracked. `build/`,
  `dist/` and egg-info remain ignored. The systemd diff only adds `LimitCORE=0`
  and its privacy comment; no prior hardening or capability bound was weakened.
- Added `docs/acceptance-v1.2.0.md`. Privileged gateway and physical-client
  evidence remains in the accepted gateway record and is not relabeled as local
  validation. No new physical DHCP, rollback execution, long-duration
  performance or application-ground-truth claim was introduced. Ready for the
  user's manual merge/tag; no merge, push or tag performed.
