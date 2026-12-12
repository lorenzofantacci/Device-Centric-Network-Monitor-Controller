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

## Working-tree observability upgrade (2026-12-01 to 2026-12-02)

- Added live polling, bounded traffic and security history, device profiles,
  optional operator login, SQLite backup and kernel policy inspection. Fixed
  tracker-owned SQLite cleanup and kept one Linux capture socket open with
  per-socket buffering and drop counters.
- **Unit/fixture/local integration:** 137 tests passed on macOS and 137 on
  Ubuntu with native nDPI, zero skips on either host. Ruff, JavaScript syntax,
  wheel and source builds passed.
- **Privileged Linux lab:** isolated two-client blocks, counter changes,
  restart persistence and cleanup passed. Two 25-second HTTP transfers at
  8.4 and 25.2 Mb/s matched independent tcpdump IP bytes and packets exactly.
- **Physical gateway:** the first wheel install rolled back after an installer
  permission error. The retry passed the unprivileged import, preserved six
  device identities and 1,475 completed flows, and verified DHCP lease reads,
  LAN DNS, WAN HTTPS, NAT configuration and empty desired restrictions. Backup
  and package rollback are in `/var/backups/dcnmc-observability/a56348e-kc43w29w`.
  Both clients remained independently visible. Physical socket drops reached
  313,869 after overnight operation. Investigate loss under real traffic before
  drawing bandwidth-accuracy conclusions beyond the isolated load tests.

## Capture profiling and IPv6 lab validation (2026-12-02)

- The physical `AF_PACKET` socket independently reported 313,869 drops.
  The old API had no matching offered-packet count. A later passive LAN
  sample contained 19,974 IPv4 frames out of 20,000 and the DCNMC socket
  registered 115 more drops over approximately 43 seconds. The `10.0.10.122`
  lease identifies the COVR-2200 access point, so it is excluded from the
  physical client acceptance count.
- Added filtered socket totals and timestamps, bounded repeat identity writes,
  atomic identity transactions, lazy classifier input and immediate release of
  Scapy payload links in live capture. A controlled profile identified Scapy
  dissection and SQLite identity work as the largest costs.
- **Privileged Linux lab:** 65-second transfers at 8.4, 25.2, 67.1 and
  134.2 Mb/s matched independent directional IP packets and bytes with zero
  socket drops. At 134.2 Mb/s the final wheel used 5.26 CPU-seconds and peaked
  at 67.7 MiB. All 33 two-second API polls passed.
- **Privileged Linux IPv6 lab:** two routed namespace clients kept separate
  logical identities. Captured IPv6 bytes and packets matched tcpdump.
  Outbound source-MAC blocking caught a second address on the same MAC,
  spared the other client, survived restart and could be removed.
- **Unit/fixture/integration:** the wheel passed 141 tests with native nDPI
  and zero skips on macOS and Ubuntu. The physical gateway remains on its
  existing build.

## Physical capture cutover and lab policy work (2026-12-02)

- Deployed the lab-tested capture wheel to the physical gateway. The initial
  readiness check preceded the first socket-stat sample and triggered a
  successful rollback. The retry waited for that sample and verified six
  identities, 7,238 completed flows, DHCP, LAN DNS, WAN HTTPS, NAT and dashboard
  access. Backup and rollback are under
  `/var/backups/dcnmc-observability/a56348e-gm6q7a4y`.
- Approximately 96 seconds of passive physical validation reported 0/42,572
  socket drops. One 32-second window matched all 12,261 IPv4 frames and both
  directional byte totals. Other comparisons had unequal totals across
  independently sampled boundaries.
  The final cumulative sample was 57/516,909 drops (0.011%). No controlled
  physical line-rate claim follows from these measurements.
- Verified the COVR rename on both radios, a fresh Ubuntu phone lease and
  matched pre-/post-NAT phone traffic. WAN and access-point mode remained
  operational. Physical IPv6 and experimental restrictions stayed disabled.
- Isolated Linux verified bidirectional IPv6 device and destination policies,
  temporary address coverage and rule persistence. In separate namespace
  tests, capture recovered after LAN recreation without restarting the
  process or changing the device ID.
- Verified the explicit HTB/IFB shaper on routed IPv4 and IPv6 with two
  simultaneous clients, live counters, unrelated-qdisc refusal and cleanup.
  Group automation, schedules, prioritisation and quarantine are pending.
- Seven live HTTP connections at 11-second spacing produced a periodic
  connection event. The irregular comparison produced none.
- The integrated wheel passed 147 tests with native nDPI on macOS and Ubuntu.
  New IPv6, shaping, security and recovery features are in the worktree and
  isolated tests. The physical system runs the earlier accepted capture wheel.

## Managed policy integration (2026-12-02)

- **Unit, fixture and local integration:** `python -m unittest discover -s tests -v`
  passed 151 tests on macOS and Ubuntu with native nDPI and zero skips. Chrome
  saved a lab bandwidth rule and group and displayed the kernel ownership
  refusal while retaining the desired rule.
- **Privileged Linux lab:** the dashboard applied independent limits to two
  simultaneous IPv6 TCP clients. Endpoint rates were 2.59/4.76 Mb/s up and
  3.87/7.70 Mb/s down at configured 3/6 and 4/8 Mb/s. A separate 3/6 Mb/s
  UDP test produced 2.899/5.796 Mb/s of payload. At an 8 Mb/s aggregate cap,
  identical 6 Mb/s limits delivered 5.797/1.930 Mb/s to high/low priority
  devices. Enlarging the bounded queue eliminated 7/6 measured drops in
  the repeated 6 MiB IPv4 uploads and improved TCP goodput from 2.72/5.15
  to 2.74/5.20 Mb/s.
- **Privileged Linux lab:** timed IPv6 destination rules expired as scheduled.
  Inbound IPv6 restrictions worked alongside shaping, and quarantine spared
  the second client. After restart and LAN recreation, verified enforcement
  returned in 3.06 seconds from reattachment. Disable removed both IFBs and
  left the existing root queue in place.
- **Physical gateway:** the migration rehearsal reopened a copy with the
  previous code. The live cutover retained all eight identities and 10,000
  flow records. DHCP lease reading, LAN DNS, WAN HTTPS, the NAT rule and
  the dashboard passed post-deploy checks. Both managed policy switches
  remain off. One 97.1-second passive window saw zero socket drops across
  105,080 offered packets. This interval used the DCNMC socket counters.
  Backup and tested baseline package are under
  `/var/backups/dcnmc-observability/a56348e-ky27mhkf`. The physical gateway
  uses wheel SHA-256 `9edd7331f26884bc46a125579fcbbbe3e947b4095ab2b8e08f99cb29af1dd421`.

## Capture and persistence acceptance fixes (2026-12-02)

- **Privileged Linux reproduction.** At 14,000 small packets/s, the previous
  build dropped 4,221 of 84,038 frames offered to its capture socket. Tcpdump
  captured all 84,000 test packets. Scapy receive/dissection averaged 55.7 µs,
  compared with 10.8 µs inside the tracker. The capture thread used 6.64 CPU
  seconds in the instrumented sample, compared with 1.04 seconds after the
  correction. A 50 ms queue sampler observed the old socket at its 8 MiB limit.
  With both builds held to 8 MiB, the new parser and drain path peaked at
  392,640 queued bytes and dropped 0/84,037 frames. A deliberate 3.2-second SQLite write
  lock independently caused a 2.31-second tracker wait and 5,360 socket drops
  out of 60,040 offered frames. GC, nDPI and analytics did not produce a
  comparable stop in either reproduction. The previous physical spike had
  no concurrent profiler, so it cannot be assigned to either mechanism.
- **Implementation.** The Linux capture source drains bounded raw-frame
  batches, with a direct TCP/UDP header path and Scapy for complex frames.
  Replay still uses Scapy. The physical gateway accepted a 32 MiB effective
  socket buffer. Periodic identity writes defer on contention. Live flow
  summaries use a bounded 4,096-entry queue with batched SQLite writes outside
  the tracker lock. Socket drop, queue overflow and persistence status are
  reported separately.
- **Red and green.** Unit tests first observed HTTP 500 on a busy policy write,
  a blocked identity expiry, missing form names, unmarked live data after an
  API error, and loss intervals disappearing after reopen/restart. The fixes
  return HTTP 503 with retry guidance and no saved policy on contention, retain
  pending writes, mark rates and graphs stale, and retain recent capture loss
  in SQLite. Native decoding parity is checked against Scapy. The final wheel
  passed 158 Python tests on macOS and Ubuntu with native nDPI and zero skips.
  `node --test tests/live_status.test.js` passed.
- **Privileged Linux acceptance.** The 14,000-packet/s run and SQLite-lock run
  produced 0/84,040 and 0/60,046 socket drops on the new pipeline. Three idle
  1,200-connection bursts matched endpoint and tcpdump counts on both builds.
  With concurrent 14,000-packet/s UDP and polling, the baseline recorded
  36,943/124,447 socket drops and retained 990/1,200 TCP flows at the cutoff.
  The exact candidate recorded 0/124,383 and retained 1,200/1,200. Two VMware
  clients sustained 385.1 Mb/s total for 65 seconds. Both completed flows
  matched tcpdump packet and IP-byte totals, with 0/61,647 socket drops. The
  dual-stack lab passed concurrent traffic, DHCP renewals and policy recovery
  2.87 seconds after LAN reattachment. Lab policies were removed afterward.
- **Physical gateway.** Installed wheel SHA-256
  `bb10967aeeb232207dc19d2ebe5007b671d3dd988a69a2941a4f8ef725d8c624`.
  The verified backup and rollback script are under
  `/var/backups/dcnmc-observability/a56348e-0mkx4mxs`. Eight identities and all
  10,000 retained flows survived the cutover. Two passive windows totalling
  92.3 seconds saw 0/547 socket drops and exact tcpdump agreement on IPv4 packet
  totals and phone byte totals. Peak one-second traffic was 0.45 Mb/s. These
  windows did not exercise the earlier physical burst conditions.

## Network canvas redesign (2026-12-02)

- The network map uses SVG links and native HTML device controls. One polling
  snapshot supplies observed rates, per-device applications and verified
  policy indicators. Historical usage loads on demand in the device drawer.
- **Chrome and local integration:** inspected fixtures with 1, 8 and 64
  devices. Exercised search, keyboard preview, expansion, focus return, fit,
  zoom, profile editing and retained usage. Inspected the stacked layout at
  reduced effective browser width. Tests cover stable node positions, stale
  measurements, initial preview choice and the read-only map response.
- **Privileged Linux lab:** both VMware clients populated the map. Over 24
  requests per endpoint, the median live response was 3.56 ms for the
  existing snapshot and 2.73 ms for the network view. Native nDPI was active.
  The Python suite passed 159 tests on macOS and Ubuntu.
- **Physical gateway:** deployed the map with a verified backup at
  `/var/backups/dcnmc-observability/a56348e-yavl76ms`. Eight identities and all
  10,000 retained flow records survived. The diagnostics recorder kept the
  same process. Afterward, Ubuntu logged USB disconnects for both physical
  adapters. A further frontend cutover stopped before replacing the package
  because the gateway prerequisite check detected unavailable capture.

- **Physical gateway after USB reconnection:** both interfaces recovered.
  HTTPS returned HTTP 200 with certificate verification, and LAN DNS resolved.
  The phone's DHCP lease and neighbour entry matched its existing device ID 7.
  Two 18-second passive LAN/WAN capture windows matched 73 and 178 phone
  packets across NAT. The DCNMC capture socket reported 0/75 and 0/188 drops
  respectively. Native nDPI reported TLS, QUIC and AppleiCloud on real phone
  flows. Other UDP traffic remained unclassified.
- **Chrome and local integration:** reviewed pointer previews, retained usage,
  keyboard focus return, the device drawer, navigation, and traffic pulses
  using physical device activity. The final map held all eight device positions
  and the metric widths across changing live samples. An isolated outage showed
  known devices without live rates or pulses. Chrome initially exposed stale
  policy text and an empty chart labelled as retained. The corrected preview
  reported unavailable policy and no live measurements.
- **Tests and cutover:** the two drawer tests first failed because the exit
  handler was missing, then passed with modal exit and reduced-motion handling.
  All 7 JavaScript tests passed. The exact wheel passed all 159 Ubuntu Python
  tests with native nDPI enabled. The final backup and rollback are under
  `/var/backups/dcnmc-observability/a56348e-bbooxye3`. The cutover preserved all
  eight identities, 10,000 retained flows and the running recorder process.

## macOS desktop application (2026-12-02)

- Built and installed `/Applications/DCNMC.app` with AppKit, SwiftUI and
  isolated WebKit views. It uses the deployed Flask templates, APIs and
  Ubuntu policy engine. The build is locally ad hoc signed.
- **Unit:** the core harness exercises VM identity, cloned MAC ambiguity,
  strict SSH forward reuse and origin/parameter validation. The discovery
  regression failed before VMware Tools guest-IP correlation was added, then
  passed. The desktop core passed 4 checks. All 7 JavaScript tests and all
  159 Ubuntu Python tests passed with native nDPI enabled.
- **Packaged local integration:** after clearing only the saved VM selection,
  the installed build distinguished the gateway from both running clones
  using VMware Tools IPs and MAC evidence. A second launch left one app
  process and the existing verified loopback tunnel. WebKit showed the live
  map, retained phone history, findings, policies and the CSV save dialog.
  The COVR login rendered in its isolated view. The gateway shutdown dialog
  was cancelled. Interface disconnect, reconnect, app quit and relaunch kept
  the same physical service and recorder processes.
- **Physical acceptance:** both USB Ethernet roles and carriers were healthy.
  LAN DNS resolved and gateway HTTPS returned HTTP 200 with certificate
  verification. One passive 18-second sample matched 371 phone packets before
  and after NAT, with 0/370 offered-frame drops on the capture socket. The
  phone appeared as device 7 and native nDPI classified active flows.
  Both idle test clients shut down gracefully. Fusion was configured to
  suspend on console close, so the physical console was minimized. Only the
  physical gateway remained powered on.
- **Remaining validation:** macOS Local Network privacy blocked direct SSH in
  the ad hoc build. This installation verified reuse of the existing strict
  SSH control master. A cold independent tunnel, host sleep, USB removal,
  and physical gateway stop/start remain unverified. USB attachment falls
  back to Fusion and the router owns its firmware-specific controls.

## Desktop lifecycle and Fusion background operation (2026-12-03)

- **Packaged macOS validation:** build 2 launched with no listener on the old
  development port or the app’s forward range. It created its own strict SSH
  session, verified the gateway API, and displayed the live map. Ending only
  that SSH control session led to automatic recreation on a new PID. Duplicate
  launch kept the same app process. The release uses ad hoc signing and includes
  Local Network recovery guidance. No additional grant was needed in the final
  successful launch on this Mac.
- **Fusion:** the user’s quit had suspended the gateway. Ubuntu was brought
  back and the Realtek WAN and ASIX LAN were attached manually using Fusion.
  Enabled **Confirm before closing**, selected **Run in Background** on the
  gateway window, then closed the library. The application quit prompt offered
  only Suspend and Power Off, so it was cancelled. Only the physical gateway
  remains running. Verified the `nogui` start and resume sequence separately on
  a disposable diskless VM with no NICs. The physical gateway’s automated cold
  boot from the app, host sleep, and deliberate service failure remain untested.
- **Physical validation:** both expected USB identities and carriers were
  visible in the desktop wizard. Ubuntu HTTPS returned 200 with certificate
  verification, LAN DNS resolved, and forwarding, NAT and the recorder were
  active. The COVR’s saved management address did not answer ARP. Its lease
  remained in dnsmasq, and Wi-Fi client connectivity was unverified.
- **Regression:** the new desktop checks for fresh SSH options, selected-VM
  start policy and USB identity failed before implementation. The final suites
  passed 7 desktop core checks, 7 JavaScript tests and 159 Python tests using
  the deployed package and native nDPI. The previous macOS bundle is retained
  in the user's DCNMC Application Support backup directory.

- **COVR and client verification:** the COVR MAC emitted IEEE 1905.1, LLDP
  and a management announcement containing `10.0.10.122`. Ubuntu sent both
  broadcast and unicast ARP probes without replies. The operator also could
  not open the management page from Wi-Fi. The phone screenshot confirmed
  `covr point A`, DHCP client `10.0.10.160`, and router `10.0.10.1`. Its
  renewed Ubuntu lease, ARP entry and DCNMC device 7 agreed. An 18-second
  independent LAN/WAN sample matched 80 outbound and 76 inbound packets
  across NAT and recorded 0/191 DCNMC socket drops. This verified the Wi-Fi
  data path separately from the unavailable management plane.
- **Packaged connectivity update:** the probe follows the AP MAC through
  DHCP and neighbour evidence, blocks administration when the address
  belongs to another MAC, and exposes separate carrier, address, DHCP,
  NAT, capture and client verification results. The installed build showed
  **Wi-Fi verified · AP management unavailable** and persisted the AP
  finding. Passed 9 desktop core checks, 3 probe fixtures, 7 JavaScript and
  159 Ubuntu Python tests. The static-IP rediscovery regression initially
  preferred the old live lease and passed after prioritizing a reachable
  neighbour with the expected MAC.
- **Cold-start preparation:** the installed app started a previously off,
  disposable VM without networking by selecting the background start path.
  The fixture was stopped after the test. Only the physical gateway remains
  running. Backed up its actual VMX on the host and verified a fresh SQLite
  and configuration snapshot at
  `/var/backups/dcnmc-observability/cold-start-e65vvtx2`. The physical VMX,
  router and policy configuration were preserved. Physical USB auto-connect
  and a full Mac restart await an approved downtime window.

### 2026-12-03 — VMware-independent gateway feasibility

- **Local macOS integration:** Apple Silicon, macOS 26.5.1 (25F80), Command
  Line Tools SDK 15.2. Built and installed the separately signed DCNMC Native
  Lab in the user's Applications directory. Apple Virtualization started
  Ubuntu, rejected a duplicate owner, and returned HTTP 200 on host-only
  vsock with no SSH process. The embedded dashboard showed the independently
  attributed client. With the macOS window closed the management port still
  returned healthy capture, one DHCP lease, 0/44 dropped/offered frames,
  1,380 upload and 2,167 download IP bytes, and 21 nDPI-classified flows.
  Reopening the app showed the same management endpoint.
- **Isolated Linux gateway integration (QEMU 11.1.4/HVF):** QMP-controlled
  guests used a Unix-socket virtual LAN. DHCP supplied the client
  `172.28.50.16` and default route through Ubuntu. The client verified HTTPS
  200 and TLS status 0. LAN/WAN captures matched TCP sequence numbers across
  the translation to `10.0.2.15`. A 141-second socket interval recorded
  0/1,732 drops, 76 nDPI classifications and 145 history writes. Blocking
  the client interrupted HTTPS and registered six nftables drops (360
  bytes). Unblocking restored HTTPS. Dedicated HTB activation protected the
  existing qdisc. Preserve-root activation failed readback with
  `Expecting value: line 1 column 1 (char 0)`. Temporary rules were removed
  and both QEMU guests were powered down.
- **Regression evidence:** the seed test went red on missing IPv4-only
  declarations, missing no-resize configuration, truncated payload delivery,
  the application's RFC 1918 validation, and missing WAN resolver
  configuration, then passed each correction. Preserved 159 Ubuntu Python,
  seven JavaScript, nine desktop core and three gateway probe checks.
- **Open issues:** an earlier native client boot on kernel
  `6.8.0-147-generic` hit a kernel fault, and a separate trial reported
  ext4 `EFSBADCRC`. Both are isolated from the working deployment. Native
  physical bridging failed configuration validation without the restricted
  `com.apple.vm.networking` entitlement. The macOS 27 USB passthrough runtime
  class was absent. QEMU exposed a libusb host backend, but no physical USB
  device was claimed. The VMware gateway and diagnostics remained active at
  their original uptime. Runtime evidence is in the experimental app's
  Application Support directory.
- **Final native restart check:** the dashboard and client identity reappeared
  after a gateway restart. Fresh client traffic did not resume in that trial.
  The app reported a shutdown timeout, and the verified isolated processes
  were stopped separately. The physical VMware gateway was the only VMware
  VM running afterward.

### 2026-12-03 — Managed QEMU gateway and shaping acceptance

- **Red and green:** Ubuntu's stock tc emitted text for
  `tc -j -s -d class show`. The new test initially applied changes before
  discovering unsupported readback. The controller now refuses explicitly
  before mutation. The appliance stages iproute2 6.18.0 and retains the
  packaged tc behind a local diversion. The existing root-queue guard
  remains in place. The QMP port test initially failed to compile without
  typed parsing, then exposed acceptance of a second non-loopback forward.
  It now requires one exact loopback forward. Seed and provider-selection
  tests also went red before implementation and pass now.
- **Privileged QEMU Linux test:** six-second UDP receiver samples for
  5/8 Mb/s limits measured 4.913/7.814 Mb/s IPv4 and 4.834/7.669 Mb/s IPv6.
  With a 12 Mb/s parent and two 10 Mb/s caps, the high- and low-priority
  clients received 9.230 and 2.082 Mb/s. The reopened receipt verified
  6,303 upload and 10,600 download class packets. Reconciliation reapplied
  the policy after removing its owned kernel state. The unrelated
  fq_codel root survived dedicated refusal, preserve-root activation and
  cleanup.
- **macOS packaged integration:** the app's local relocatable QEMU
  11.1.4 runtime loaded with no Homebrew dylib links. From an unprovisioned
  ARM64 image it booted using HVF, provisioned the guest, and displayed
  device 1 at `172.28.50.16`. QEMU PID 72380 and the loopback dashboard
  survived desktop quit/relaunch. App-managed ACPI shutdown worked.
  A new QEMU PID served the same persistent device identity and the client
  resumed certificate-verified HTTPS after reconnecting to the virtual
  LAN. An explicit stop survived desktop relaunch. The lab-only build now
  bypasses Fusion discovery when unconfigured, and the installed lab is
  left open with its guest off.
- **Regression:** 160 Python tests passed under Ubuntu in QEMU with native
  nDPI loaded. The first archive omitted referenced repository files.
  After staging those files, the complete run passed. macOS ran 160
  tests with four native skips. Seven JavaScript checks, eleven desktop
  core checks, three gateway probe checks and two appliance seed tests
  passed.
- **Physical safety and gates:** IORegistry showed VMware as exclusive
  owner and a capture entitlement requirement on both Ethernet adapters.
  The host needs spare USB matches for non-disruptive qualification.
  Physical USB reattachment, host sleep and wake, Apple Virtualization
  client kernel stability, and a distribution-signed installer remain
  unaccepted. The production gateway's original uptime and both active
  services were verified. The migration and fallback checklist is in
  `desktop/qemu/README.md`.

### 2026-12-03 — Standalone provisioning and physical qualification gate

- **Red and green:** added a provisioning test for checksum failure,
  failed disk preparation, atomic publication and reuse of the persistent
  disk. It failed before the installer existed and passes. A second test
  checks that QEMU management can use the pinned virtio MAC and IPv4
  address without a default route. The isolated candidate then confirmed
  the correct Linux address inventory command and returned the dashboard.
- **macOS integration:** installed the separate DCNMC Standalone Lab.
  Fresh launch created the private appliance from the bundled, verified
  template and started Ubuntu/QEMU without a folder selection. The dashboard
  reached healthy state with nDPI. It survived desktop quit. An intentional
  termination of just the isolated standalone VM was followed by automatic
  relaunch recovery on the same disk and a new management endpoint. The app
  shut down the test guest cleanly. The primary installation was preserved.
- **Physical backup and rehearsal:** the original VMware guest was off at
  inspection. It resumed management after a background start. Both
  Ethernet adapters were visible to macOS but absent from the guest. Made
  online SQLite snapshots and hashed configuration/diagnostics archives,
  including VMware metadata and recorded adapter identities. Both DBs passed
  integrity checks; the candidate matched all 20 table counts across them,
  including 9 device records and 10,000 flow histories. It verified DNS and
  nftables syntax, reported nDPI healthy and capture unavailable through
  its restricted management NIC, and had no management default route.
- **Release boundary:** staged exact QEMU source and notices, EDK2 notices,
  and provenance for 25 installed formulae. Developer ID and a complete
  dependency source bundle are pending. Verified Mac TLS on en0. No USB
  ownership was released or claimed, and physical QA needs an explicitly
  approved window and a verified working VMware fallback.

### 2026-12-04 — Physical QEMU USB qualification

- **Privileged Linux gateway:** before handoff, Fusion attached both USB
  Ethernet adapters. Ubuntu showed the recorded MACs and both links, verified
  ASK4 HTTPS with HTTP 200 and certificate verification, and captured on the
  physical LAN. Verified the archived backup checksum and took a separate
  integrity-checked SQLite snapshot with nine devices.
- **macOS local integration and privileged Linux gateway:** released both
  adapters by shutting down the original Ubuntu guest. QEMU/HVF listed both
  devices at 5 Gb/s USB speed after adding the exact vendor, product and
  serial matches. On a repeat with the candidate's management endpoint
  responding, Ubuntu/DCNMC continued to report the expected ASIX LAN
  interface absent with zero normalized packets. QEMU logged repeated
  `libusb_detach_kernel_driver: -3 [ACCESS]`. Its signature carries the
  hypervisor entitlement only. The failed host-driver detach and missing
  guest LAN prevented any physical forwarding or enforcement acceptance.
- **Rollback:** detached both devices from QEMU, shut down the isolated
  appliance over QMP, and reattached both to the unchanged VMware guest.
  Fusion needed manual USB selection on restart. The VMware boot's
  network-online wait timed out at about two minutes on the first rollback,
  after which SSH and DCNMC responded. Mac Wi-Fi independently returned
  HTTPS 200 with certificate verification during the handoffs. No production
  application replacement, policy changes or macOS security changes were made.
- **Final physical check:** VMware retained the original MACs and gateway IPs.
  The COVR sent a DHCP request, received an ACK for `10.0.10.122`, and replied
  to the gateway. WAN HTTPS and LAN DNS succeeded. The production desktop
  dashboard reopened with nine stored devices, healthy nDPI and zero socket
  drops over 24 offered frames. That short sample did not include a new
  phone lease or observed forwarded client traffic. Physical shaping and
  enforcement acceptance remain pending.

### 2026-12-04 — Privileged USB qualification preparation

- **macOS inspection:** the installed standalone QEMU 11.1.4 and libusb
  1.0.30 match the earlier qualification binaries. The Darwin backend
  returns `LIBUSB_ERROR_ACCESS` before capture re-enumeration when the process
  lacks device authorization and root privileges. Apple documents both
  authorization paths. Current evidence establishes the permission failure.
  Driver behavior after authorized capture remains unverified.
- **Qualification correction:** QEMU's generic `serial` property does not
  filter physical USB devices. The new isolated probe validates host serials,
  location and VMware ownership using IORegistry, then requires unique
  VID/PID and libusb port matches. Linux qualification requires both original
  serials and MACs, bound drivers, and carrier before the forwarding tests.
- **Local integration:** ran five checks for qualification evidence and USB
  selection. An initial guest dry run omitted the inventory output and timed
  out. The corrected Ubuntu fixture booted without a virtual NIC, reported
  its empty USB inventory, accepted emulated USB hotplug over private QMP,
  and exited following ACPI shutdown. No macOS root command was run. The
  read-only vmnet interface list currently returns `en0` only while Fusion
  owns both Ethernet adapters.
- **Privileged Linux baseline:** verified WAN TLS, DNS, the COVR at
  `10.0.10.122`, both original links, and the existing dashboard and capture.
  Verified the backup archive checksum and a fresh integrity-checked SQLite
  backup with nine devices. Root capture and USB handoff remain gated on
  explicit approval. VMware remained running with both adapters attached.

- **Authorized follow-up:** the operator approved the one-time root probe and
  COVR downtime. The updated scratch guest will send targeted Ethernet ARP
  requests to the existing ASK4 next hop and COVR from the original adapter
  MACs. Six local harness tests passed, including reply validation. macOS
  requires interactive authentication for `sudo`, and the computer-control
  tool rejects Terminal access. The operator has the local launcher command.
  VMware remains online pending a locally authenticated diagnostic boot.

### 2026-12-04 — Authorized diagnostic boot retry

- **macOS local integration:** administrator authentication and the
  root-owned artifact checks succeeded. QEMU/HVF started. The diagnostic
  launcher timed out waiting for the Linux inventory before it was armed for
  physical USB. VMware retained both adapters throughout the attempt.
- **Reproduction and recovery:** the scratch guest could wait behind
  `systemd-networkd-wait-online` and delayed cloud-init finalization.
  Provisioned a static boot-only virtio link with QEMU peer restriction,
  DHCP and router advertisements disabled, and no default route. Run the
  fixed diagnostic through an early cloud-init command, retain useful boot
  logs on failure, and allow the documented USB re-enumeration time. The
  revised unprivileged dry run reported the Linux inventory, passed its QMP
  hotplug check, and exited cleanly. All six targeted harness checks passed.

### 2026-12-04 — Authorized boot confirmed and handoff synchronized

- The revised administrator-run guest booted, printed its empty USB
  inventory, and shut down cleanly after the handoff window expired. The
  original VMware VM was never stopped and retained both USB adapters.
- Added an unprivileged watcher for this qualification. It requires a new
  session's readiness and a matching live root-owned QEMU process. It
  rejects the previous session and completion logs, then hands off through
  the existing address and Mac Wi-Fi guards. The rollback waits for the
  scratch QEMU process to exit before restarting VMware. Two focused watcher
  tests and the six qualification tests pass. A replay of the expired session
  was rejected without changing the running gateway.

### 2026-12-04 — Root USB ownership verified and VMware restored

- The watcher verified the fresh root QEMU process and guest readiness,
  then requested a graceful VMware shutdown at 15:44:01. At 15:44:31,
  macOS IORegistry recorded QEMU PID 60248 as the exclusive owner of both
  original physical adapters. This verified host USB ownership with the
  administrator-run runtime.
- Ubuntu's expected-serial inventory stayed empty and the 30-second check
  timed out. No physical packet probe ran. The retained host log contains
  `libusb_kernel_driver_active: -5 [NOT_FOUND]`. The test could not determine
  whether enumeration failed or the guest could not read the serials.
- QEMU shut down and VMware restart began at 15:44:39. Reattached both
  adapters through Fusion. At 15:47:20, the original MACs and addresses were
  present, WAN HTTPS returned 200 with certificates verified, LAN DNS
  answered, and forwarding and NAT counters were active. The COVR and the
  known phone were reachable. DCNMC had nine devices and healthy nDPI and
  capture, with zero socket drops over 1,028 offered packets. The Mac's
  independent ASK4 Wi-Fi passed HTTPS during and after handoff.
- Added unfiltered Linux USB inventory, bounded USB kernel messages and
  focused QEMU USB traces to the isolated fixture. No hardware test was
  repeated. Nine targeted checks and the emulated USB dry run passed.
  The production app and physical gateway continue to use VMware.

### 2026-12-04 — USB enumeration qualification preflight

- The earlier root run's `-5 [NOT_FOUND]` log came from the macOS kernel
  interface lookup. QEMU continues past that result, so it does not establish
  whether the guest enumerated either USB device. The expected-serial filter
  in that diagnostic could also hide a device with an unreadable serial.
- The Ubuntu 24.04 diagnostic kernel exposed both xHCI hubs, but its original
  image lacked `r8152`, `cdc_ncm`, `ax88179_178a`, and `usbnet`. Verified the
  matching arm64 Ubuntu `6.8.0-147.147` package against the signed archive
  metadata. The revised scratch guest loaded the required modules. It
  enumerated an emulated 480 Mb/s tablet and a 5,000 Mb/s storage device
  on the intended xHCI ports, with the corresponding QEMU and Linux views.
- The revised physical harness matches VID/PID, virtual USB topology and
  original Ethernet MACs. It records full QEMU controller and USB views,
  unfiltered Linux `lsusb` and `lsusb -t`, sysfs, kernel and link evidence.
  An observed new USB kernel event can extend the enumeration wait from
  20 seconds up to a hard 45 seconds per phase. An unsuccessful simultaneous
  test falls back to separate Realtek and ASIX phases after device release.
  Eleven targeted checks and the isolated dry run passed.
- The watcher and rollback procedure are retained. Verified both backup
  hashes, SQLite integrity, the running VMware gateway, and independent
  ASK4 Wi-Fi. The next physical handoff requires administrator and downtime
  approval. No permanent helper was implemented or installed.

### 2026-12-04 — Simultaneous and individual privileged qualification

- The coordinated shutdown began at 16:20:46. QEMU was the exclusive macOS
  owner and reported attached SuperSpeed devices in all three scenarios.
  The simultaneous case assigned guest addresses 1 and 2, and each
  individual case assigned address 1. Control traces recorded successful
  descriptor transfers, configuration requests, and interface claims for
  both adapters. All 350 logged asynchronous USB completions returned zero.
- The guest reporter emitted only its boot inventory before becoming silent.
  The control traces demonstrate more progress than the guest report shows.
  The run did not establish Linux Ethernet binding, carrier or bidirectional
  ARP. None of the three scenarios met the full qualification criteria.
- QEMU was stopped and VMware restart began at 16:21:52. Reattached both
  adapters in Fusion. At 16:24:42 the original MACs and addresses were
  restored. Certificate-verified WAN HTTPS, LAN DNS, COVR reachability,
  DHCP leases, dashboard, capture and nDPI were verified. Forwarding and
  the original NAT rule were present. There was no fresh client-side NAT
  traffic in the verification sample. The Mac's ASK4 Wi-Fi stayed online.
- Moved scratch Linux diagnostics to a dedicated virtio serial channel
  outside the login console and added a liveness heartbeat. The revised
  dry run retained heartbeats after boot and enumerated both emulated USB
  speeds under xHCI. Twelve targeted checks passed. No physical rerun,
  privileged helper, or production migration was performed in this turn.

## 2026-12-12 — Independent reliability remediation

- Red on the review baseline. Five integration checks reproduced eviction
  of a scheduled policy target, uncaught shaping lookup failure, refresh
  lock timeout, unbounded tracker state, and an IPv6 admission exception.
  The new Swift recovery test first failed to compile because there was
  no pending-request implementation.
- Green and integration. Gateway fixes in `81746fb` and desktop fixes
  in `8da890e`. The first full run caught a bulk-read query-budget
  regression. The original assertion passed after expiry skipped protection
  reads on the no-stale-claim path. The final macOS regression ran 185
  tests with 181 passes and four native skips. JavaScript passed seven,
  desktop core passed 13, gateway probe passed three, and the experimental
  seed tests passed three.
- Privileged Linux lab. Native nDPI and the combined identity integration
  tests passed. A matched sender and tcpdump confirmed packet and IP-byte
  accounting through 6,000 packet/s on veth, then measured and quantified
  loss at saturation. Actual nftables enforcement dropped three packets
  while another client remained reachable. Candidate shaping passed IPv4,
  IPv6, priority, receipt recovery and queue preservation. The physical USB
  path still requires separate qualification.
- Verified the candidate wheel contents against the gateway commit and
  the desktop bundle signature. Preserved the installed Mac app and VMX in
  a new rollback copy. The Fusion guest did not respond over either recorded
  management address. Deployment and disruptive physical scenarios await
  authorised recovery and a verified guest backup. See the engineering
  report for metrics, artifact hashes and acceptance steps.

### 2026-12-12 — Physical deployment and wake qualification

- The original VMware gateway recovered by cold boot after a targeted
  SIGTERM and a failed Fusion force shutdown. Checked the VMDK chain
  structurally after boot and verified guest filesystems and SQLite.
  The verified guest and desktop rollback artifacts were retained.
  Deployed the source-matched gateway wheel and desktop executable.
- Privileged Linux gateway validation. Physical HTTP downloads through
  COVR reached 180 Mb/s for 20 seconds without reported capture drops.
  Actual endpoint policy tests passed. Fusion-only suspend/resume restored
  management, both USB roles, capture and the persisted restriction.
- The separate user-initiated macOS sleep and wake cycle restored VIX in
  0.800 s, SSH in 1.528 s and USB, capture and rule projection in 6.546 s
  after the kernel wake timestamp. Verified DHCP renewal, DNS, WAN HTTPS,
  NAT, attribution, native nDPI and SQLite. Both IPv4 destination drop
  counters increased by three packets and 252 bytes on physical handset
  probes. Verified temporary policy and network cleanup.
- The scope-matched post-wake repeat matched 12,245 upload and 677,753
  download IP bytes. The first short wake sample and original Fusion
  upload difference cannot be resolved packet by packet. Observed one
  successful USB-triggered DarkWake-to-FullWake transition. The original
  AOP-triggered management hang did not recur in this test and unattended
  maintenance wake resilience remains unverified.
