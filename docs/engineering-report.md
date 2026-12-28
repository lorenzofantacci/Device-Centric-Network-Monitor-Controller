# DCNMC Engineering Report

> This report was moved from the repository root to `docs/engineering-report.md`
> during the public presentation rework. The development log, scratch patch
> files, raw benchmark scripts, and local backup archives referenced in the
> historical sections below are retained offline and are not tracked in this
> repository; interface names encoding hardware MAC addresses and site-specific
> ISP details have been genericised.

**Initial review:** 2026-12-10 · **Remediation:** 2026-12-12 (see §13)
**Engagement:** Independent engineering audit and production-readiness work on the
Device-Centric Network Monitor & Controller (DCNMC), continuing directly from the
previous session's verified context and isolated working copy.

Sections 1–10 document the initial audit and the evidence available to it.
Section 11 records a later integration and physical deployment. Section 13
records the independent remediation, including new local and isolated Linux
measurements and the state of physical qualification.

---

## 1. Initial architecture and baseline

The audited tree is the authoritative checkout
(`Device-Centric-Network-Monitor-Controller`, HEAD `a56348e` plus the existing
uncommitted observability/IPv6/desktop work — 46 dirty entries, preserved
untouched throughout). The application architecture, as confirmed by
inspection and the prior accepted acceptance records:

- **Capture:** LAN-side `AF_PACKET` (pre-NAT outbound, post-reverse-NAT
  inbound), bounded batch drain, direct TCP/UDP header fast path with Scapy
  fallback, per-socket drop/queue counters, one socket generation tracking.
- **Attribution/identity:** MAC-anchored logical identities in SQLite
  (`devices`, `device_macs`, `device_addresses`, `device_hostnames`,
  `device_ipv6_addresses`), dnsmasq lease-file polling, DHCP current-address
  precedence, temporal address evidence, IPv6 observation.
- **Tracking:** device-oriented bidirectional TCP/UDP flow reconstruction with
  generations, SYN-sequence retransmission handling, event-time/live-time
  expiry modes, bounded active-flow capacity, bounded recent history.
- **Classification:** pinned nDPI 5.0 via a small LGPL-clean C shim; DNS
  A/AAAA context from plaintext UDP responses; separate DNS/nDPI evidence.
- **Persistence:** SQLite completed-flow summaries (bounded), bounded
  analytics buckets, state dir 0700, backup with `O_EXCL`/0600.
- **Enforcement:** dedicated `inet dcnmc` nftables table with ownership
  marker/handle verification, atomic checked transactions, desired/applied
  state separation; IPv6 MAC-based outbound/inbound rules; HTB/IFB shaping.
- **UI:** loopback-only Flask app with optional operator auth; SVG network
  map; macOS desktop app (VMware/QEMU/experimental lab modes).

All 112+ historical tests, the two v1.1/v1.2 gateway acceptances, the
observability upgrade (158–159 tests), the canvas and managed-policy lab
validations recorded in the development log (kept offline) were treated as verified history; the
newly audited behavior below was independently re-verified in this engagement.

## 2. Baseline measurements (previous session, isolated local synthetic)

Recorded by the prior session in `baseline.json` (same working copy, same
Python 3.12.2), later compared against two post-improvement runs
(`after.json`, `after2.json`). Kinds: `isolated local synthetic benchmark`.

| Metric | Baseline | After | After (2nd run) |
|---|---|---|---|
| Decode throughput (50k packets) | 363,601 pkt/s | 376,310 pkt/s | 374,301 pkt/s |
| Tracker (in-memory) 30k packets | 18,835 pkt/s | 20,940 pkt/s | 20,750 pkt/s |
| Tracker RSS (in-memory) | 66.0 MiB | 69.9 MiB | 67.0 MiB |
| Tracker (SQLite) 30k packets | 52,345 pkt/s | 83,155 pkt/s | 83,772 pkt/s |
| Tracker RSS (SQLite) | 70.1 MiB | 74.1 MiB | 72.0 MiB |
| `network_snapshot` (100 dev / 2k flows) | 43.4 ms | 6.94 ms | 5.94 ms |
| `snapshot_ms` (SQLite variant) | 87.1 ms | 41.8 ms | 6.22 ms |
| Analytics flush (per flush) | 0.26 ms | 0.25 ms | 0.24 ms |
| History empty flush (20x) | 0.555 ms | 0.536 ms | 0.544 ms |
| History rows / db bytes | 10,000 / 3.70 MB | unchanged | unchanged |

Interpretation: the dominant management-path cost was the O(devices) identity
query fan-out (multiple queries per device per snapshot) and per-snapshot flow
rescans; the tracker write path improved ~60% under SQLite. Decode, analytics
and history costs were already at parity.

## 3. Confirmed defects and their severity

Findings confirmed during the audit (read-only code review plus in-memory
reproductions where stated). "Remaining" = still open at the end of this
engagement.

| # | Finding | Severity | Status |
|---|---|---|---|
| 1 | **Cross-MAC packet steals an active DHCP-bound current address and suppresses a logical block.** A frame from an unknown MAC claiming a leased IP created a new device, cleared the victim's `current`, and `current_ips()`-based policy resolution dropped the victim's nft rule while the desired block remained; the next victim packet flipped it back (churn). Reproduced in-memory before the fix. | **High** | **Fixed** (§4.5) |
| 2 | Packet-sourced `current` addresses never expire; a silent device keeps stale blocks/attribution until a new lease or a different-MAC packet clears it. | Medium | **Fixed (bounded horizon)** (§11.2) |
| 3 | Late packet after `expired`/`capacity`/`replaced` finalization starts a pseudo-flow; 300 s idle TCP default splits long-lived idle connections and resets nDPI state (bytes not double-counted). | Medium | Remaining (design/accuracy) |
| 4 | LAN client can create unbounded device identities with spoofed MACs/IPs; no device cap/prune; per-page-load snapshot cost grows. | Medium (DoS) | **Fixed (bounded capacity)** (§11.2) |
| 5 | Shipped `deploy/config.toml` has no `password_hash_file` → unauthenticated loopback management surface (documented, SSH-tunnel-boundary design; risk only if local principals untrusted). | Medium (conditional High) | Remaining (design-accepted) |
| 6 | Global (not per-source) login throttle permits operator lockout from any loopback principal. | Medium | Remaining |
| 7 | Desktop: noninteractive sudo + unrestricted `tcpdump` requirement is root-equivalent; no supplied sudoers restriction. | High (desktop path) | Remaining |
| 8 | Desktop/QEMU: no host NIC/USB passthrough exists in any launch vector; documented physical migration cannot be performed by the app. | High (lab path) | Remaining |
| 9 | Desktop: build replacement is not transactional (post-copy signature failure leaves a broken bundle). | Medium | Remaining |
| 10 | Lab QEMU gateway service runs as root (no `DynamicUser`/capabilities, unlike production). | Medium | Remaining |
| 11 | Backup destination TOCTOU symlink swap (attacker-writable backup dir). | Low | Remaining |
| 12 | Plaintext DNS-over-TCP answers missed (two-byte length prefix). | Low | Remaining |
| 13 | IPv4 multicast/`255.255.255.255` become remote upload flows (IPv6 equivalents excluded). | Low | Remaining |
| 14 | IPv6 packet for an address-only provisional IPv4 identity can create a second logical device. | Low | Remaining |
| 15 | IP-based `_devices` map can return a stale owner after address reuse (snapshots are device-ID keyed; UI impact limited). | Low | Remaining |

Explicitly **design limits, not defects** (documented in `docs/architecture.md`
and re-confirmed): retransmission/duplicate counting under IP-byte semantics;
no IPv4 fragment reassembly or flow merge; no packet deduplication across
mixed captures; MAC randomization creates new logical devices and can bypass
MAC-based IPv6 blocks; NDP/DHCP/MAC evidence is unauthenticated; fixed DNS
context window without TTL handling; nDPI blind spots for encrypted
app-layer traffic; WAN-capture unsupported.

## 4. Implemented fixes

All fixes were first implemented and verified in an isolated audit working copy
(retained offline); during the second session (§11) the change set
was also applied to the authoritative repository's working tree with a
verified pre-integration backup, without committing or merging. The complete
change set is exactly 15 files (6 source, 7 test, config example, and
docs), captured as per-file patches plus a git-applicable combined patch
(§10).

### 4.1 Batched identity snapshot query (`identity.py`)

- **Root cause:** `IdentityStore.devices()` selected device IDs and then called
  `device()` per row; each call re-ran lease expiry plus four child-table
  queries, making every management snapshot O(devices × queries).
- **Fix:** one expiry probe plus one query per table, assembling the same
  `DeviceIdentity` objects in the same ordering from in-memory grouping.
- **Evidence:** `test_bulk_device_read_matches_individual_records` (bulk ==
  per-device), `test_bulk_device_read_uses_one_query_per_table` (≤6 statements
  for 8 devices), and the `snapshot_ms` reduction 43.4 → 5.9–6.9 ms (§2).

### 4.2 Tracker snapshot flow grouping (`tracker.py`)

- **Root cause:** `network_snapshot` and `_device_snapshot` rescanned every
  active and recent flow for every device (O(devices × flows)).
- **Fix:** group flows by `device_id` once per snapshot; `_device_snapshot`
  accepts the pre-grouped flow lists (single-device callers unchanged).
- **Evidence:** snapshot_ms improvements above; per-device flow counts
  unchanged (`test_network_snapshot_groups_recent_flows_per_device`, plus the
  expanded two-device active/recent distribution assertions).

### 4.3 Snapshots no longer commit coalesced identity touches (`tracker.py`)

- **Root cause:** read-only snapshots flushed pending coalesced identity
  touches to SQLite, committing management-path writes under the tracker lock
  on every page load.
- **Fix:** only `expire()` (expiry worker, lease ingest, shutdown) flushes
  touches; snapshots render from current state.
- **Evidence:** `test_snapshots_do_not_commit_pending_identity_touches`.
- **Accepted semantic change:** identity `last_seen` can lag live traffic by up
  to the expiry poll interval; packet/flow accounting is unaffected.

### 4.4 Expiry-worker resilience + health surfacing (`service.py`, `web.py`)

- **Root cause:** a transient storage/flow exception in `_expiry_worker` killed
  expiry, history flushing and analytics flushing for the process lifetime,
  silently.
- **Fix:** per-iteration `except Exception` capture, `expiry_error` in
  `ServiceStatus` (logged with traceback), cleared on success; `/healthz`
  returns 503 while set.
- **Evidence:** `test_expiry_failure_is_reported_and_worker_recovers`,
  `test_health_reports_expiry_worker_failure` (503 while the error is set,
  back to 200 once the worker reports recovery).

### 4.5 Cross-MAC DHCP-bound address-theft guard (`identity.py`) — new in this session

- **Root cause (defect 1):** `_observe()` computed "may this observation become
  current?" only against the *observing device's own* current row
  (`protected_dhcp`). A packet from an unknown MAC claiming an address that was
  **DHCP-leased and unexpired to a different device** therefore became current
  and the cross-device clearing statement erased the victim's DHCP-bound
  `current`. Because logical device/destination blocks resolve **only** through
  `current_ips()` (`policy.py` `_validated_desired_state`), the victim's
  applied kernel drop rule disappeared while the desired block row remained
  — a LAN source-spoofing host could suppress (or ping-pong) enforcement for
  the blocked device. This contradicted the documented "active DHCP lease
  outranks a straggling packet" precedence.
- **Fix:** before an `source='packet'` observation may become current, a single
  indexed query (`device_addresses_current_ip` on `(ip, current)`) rejects the
  promotion when the address is `current = 1`, `source = 'dhcp'`, bound to a
  **different** device, and the lease is active (`lease_expires_at IS NULL OR
  > observed_at`). The observation is still recorded as non-current temporal
  address evidence (UI-visible), no reconcile is triggered (no nft churn), and
  the victim's current address survives.
- **Preserved semantics:** authoritative lease-file ingest (`source='dhcp'`)
  still legitimately rebinds addresses across devices (IP reuse by a new MAC);
  packet-vs-packet disputes between MACs still resolve to the newer packet
  (`test_ip_reuse_updates_both_logical_device_current_states` unchanged);
  expired leases are legitimately takeable by packets;
  same-MAC lease precedence (`protected_dhcp`) is unchanged.
- **Red/green:** before the fix, the three new regression tests reproduced the
  audit exactly (`stolen.identity.current_ip == "10.0.10.11"`, victim block
  suppressed after `reconcile_identity_change()`); the standalone
  reproduction script reported `BUG REPRODUCED` (exit 2). After the fix all
  three pass and the script reports `no theft observed`:
  - `test_unknown_mac_packet_cannot_steal_active_dhcp_current_address`
    (evidence retained as non-current, victim unchanged, no flip-flop on the
    victim's next packet)
  - `test_expired_dhcp_lease_permits_cross_mac_takeover` (guards the
    legitimate post-expiry takeover path)
  - `test_spoofed_cross_mac_packet_cannot_void_logical_block`
    (policy level: applied drop rule survives the spoof frame)
  - `test_previous_owner_packet_cannot_reclaim_reassigned_dhcp_address`
    (the churn variant: after the DHCP server reassigned the address to a new
    MAC, the previous owner's frames stay non-current evidence instead of
    stealing the lease back)
  - `test_coalesced_previous_owner_touch_cannot_reclaim_reassigned_address`
    (tracker level: the same protection holds through the coalesced
    identity-touch flush path, both direct and after `expire()`)

### 4.6 Independent review

A separate reviewer agent re-derived the whole 9-file change set from scratch
and executed five adversarial scenarios against the pre-fix code (imported
read-only from the authoritative tree) versus the fixed code:

- **Verdict: all five changes approved; no confirmed defects.** Every new
  test was verified to fail on revert (true red/green).
- Scenario matrix confirmed: spoof-vs-active-lease blocked; DHCP ingest still
  authoritatively rebinds across devices; a legit DHCP reassignment after a
  spoof attempt resolves correctly; expired-lease takeover still permitted;
  infinite (`NULL` expiry) leases are treated as active; the coalesced-touch
  flush path cannot bypass the guard; no churn path remains.

## 5. Tests before and after

**Before the hijack fix** (working copy as left by the previous session):
the two theft assertions failed exactly as the audit predicted
(`AssertionError: '10.0.10.11' is not None`); the expiry-takeover guard test
passed from the start (it pins behavior that must not regress). The
independent reviewer additionally executed the new tests against the
pre-fix code and confirmed each fails on revert.

**After all fixes — full regression results (this session, macOS):**

| Suite | Command (env noted) | Result |
|---|---|---|
| Full Python suite | `.venv/bin/python -m unittest discover -s tests` with `PYTHONPATH=src` | **171 tests, OK, 4 skipped** (pinned native nDPI skips) |
| Focused hijack/identity tests | `python -m unittest -v` (named tests) | all OK |
| JavaScript | `node --test tests/live_status.test.js tests/network_layout.test.js` | **7/7 pass** |
| Desktop gateway probe | `python desktop/Tests/test_gateway_probe.py` | 3/3 OK |
| Desktop seed fixtures | `python desktop/experimental/tests/test_seed.py` with `PYTHONPATH=src` | 3/3 OK |
| Lint | `ruff check src tests tools` | All checks passed |
| Format | `ruff format --check src tests tools` | Only pre-existing `tests/test_shaping.py` drift remains (present identically in the untouched authoritative tree) |
| Bytecode | `compileall -q src tests tools` | OK |
| Patch applicability | `git apply --check dcnmc-fix-all.patch` in the authoritative repo | Clean (dry run only) |

Environment notes for reproducibility: no environment has flask+scapy+pytest
together; the suite runs under `unittest` with the authoritative repo's
`.venv` (flask 3.1.3 + scapy) and `PYTHONPATH=src`. Two known traps were
avoided and are documented in the appendix: cold imports from that `.venv`
can stall tens of seconds; running without `PYTHONPATH=src` imports a stale
installed package from `.venv/lib/.../site-packages` and fails on the
observability-era config schema.

## 6. Performance measurements (this session)

**Post-fix sanity rerun of the previous session's mixed workload**
(`bench_loop2.py`: unique devices, 3,000 packets over 30 event-seconds, 30
expiry ticks, per-device flow grouping active):

| Scenario | Devices/flows | Process 3,000 pkts | Expire per tick | Snapshot |
|---|---|---|---|---|
| run_100 | 100 / 3,000 | 1,426 ms | 0.52 ms | 11.32 ms |
| run_200 | 200 / 6,000 | 3,056 ms | 1.17 ms | 24.67 ms |

(kind: isolated local synthetic benchmark; consistent with the previous
session's after-runs, i.e. no regression from the hijack guard.)

**A/B cost of the hijack guard** (`bench_observe_ab.py`: 10,000
`IdentityStore.observe_packet` calls with a file-backed DB and per-call
commit; 100 active foreign DHCP leases present in the leased case; pre-fix
code imported read-only from the authoritative tree):

| Configuration | Plain (no leases) | Leased (guard active) |
|---|---|---|
| Pre-fix (authoritative `_observe`) | 4.442 s | 4.898 s |
| Fixed (`dcnmc-run`) | 4.648 s | 4.458 s |

The differences are within run-to-run noise (each observation's transaction
commit dominates at ≈0.45 ms). The guard's indexed lookup is not measurable
against commit overhead, and in the live tracker path repeat observations of
the same (MAC, IP) are coalesced before reaching the store, so the guard runs
once per new/flushed pair rather than per packet.

No gateway-side or line-rate measurement was attempted (same constraint as the
previous session: avoid resource-intensive interference with other workloads).

## 7. Security posture summary

**Verified controls (re-confirmed during audit):** loopback-only binding and
Host-header validation; per-process session keys with `HttpOnly`,
`SameSite=Strict`, CSRF on every mutating route; no shell execution anywhere
(fixed argv for `nft`, `tc`/`ip`, `systemd-hwdb`); parameterized SQL
throughout; nftables ownership marker+handle, `--check` before apply, atomic
replace, no global flush; bounded analytics/history; `DynamicUser` +
`CAP_NET_ADMIN`/`CAP_NET_RAW` + `NoNewPrivileges` in the production unit;
CSV formula escaping; no XSS sinks.

**Changed by this engagement:** the High cross-MAC DHCP-bound identity
hijack (defect 1) is fixed and regression-tested; `/healthz` now also fails
closed (503) on expiry-worker errors, so a silently wedged expiry loop can no
longer report `ok`.

**Open security items (ranked):** loopback unauthenticated management when no
`password_hash_file` is configured (design-accepted; enable the hash to
close); global login-throttle lockout (make per-source); unbounded spoofed
identity growth (add a device cap/prune policy with bounded-state semantics
matching flows); backup-directory TOCTOU (require an operator-owned
directory); password-hash file mode guidance; INFO access-log query-string
exposure; desktop sudo/tcpdump grant scope.

## 8. Deployment readiness

- **Production (supported):** Ubuntu 26.04 LTS ARM64 gateway, VMware-hosted or
  physical USB Ethernet, one WAN + one IPv4 LAN, manual install. This is the
  only privileged-tested path (records: `docs/acceptance-2026-09-03.md`,
  `docs/acceptance-v1.1.0.md`, `docs/acceptance-v1.2-gateway.md`,
  `docs/acceptance-v1.2.0.md`, the observability-era gateway cutovers in
  the development log (kept offline), and the 2026-12-11 integration deployment in §11.5 —
  which currently awaits adapter reattachment for its traffic-dependent
  checks).
- **Desktop app:** operational controller/diagnostics for an existing gateway;
  requires Fusion/`vmrun`, existing SSH config, guest tools and (currently)
  noninteractive sudo. Not independent of the gateway.
- **QEMU/HVF / Apple Virtualization / standalone lab:** lab-only by design.
  The documented physical-USB migration is not implementable by the current
  app (no host device attachment in any launch vector); qualification runs
  never established guest Ethernet binding/carrier.
- **Upgrade/rollback:** manual, sequence-based, with verified backups; the
  desktop build replacement path is not transactional (defect 9).
- IPv4-only statements in the top-level README are stale relative to the
  shipped IPv6 observation/enforcement modules (documentation debt).

## 9. Remaining limitations

1. All new fixes are validated at unit/fixture/in-memory level on macOS;
   gateway-side revalidation (a wheel cutover with the usual verified backup
   and rollback procedure) has not been attempted and should be the next
   privileged step.
2. Defects 2–15 (§3) remain open, each with the recorded severity and
   reproduction notes from the audit.
3. Residual identity-model risks that this fix does not (and cannot) close
   without switch-level controls: an attacker who actively completes a DHCP
   handshake with a spoofed victim MAC becomes, by the documented
   MAC-anchored identity model, indistinguishable from the victim and can
   move the victim's current address (the lease file is the trusted source of
   truth); MAC randomization still creates new identities; NDP/DHCP evidence
   remains unauthenticated.
4. **Deliberate semantic consequences of the hijack guard (independent-review
   findings, documented):**
   - An infinite (`NULL`-expiry) DHCP lease now pins its address until a
     *lease-file* ingest replaces it; a departed device's stale infinite
     lease can no longer be displaced by packet observations. Legitimate
     replacement paths (a new lease for the address, lease removal) are
     unchanged; a statically configured host colliding with a stale infinite
     lease is an operator-resolvable configuration conflict the UI makes
     visible.
   - Packet-sourced current addresses remain takeable by cross-MAC frames
     (pre-existing semantics, pinned as intended by the existing
     `test_ip_reuse_updates_both_logical_device_current_states`); closing
     that residual requires defect 2's expiry horizon, not the lease guard.
5. Benchmarks are isolated synthetic runs; physical line-rate and overnight
   socket-drop behavior on the real gateway are outside this engagement's
   boundary (physical windows previously measured 0–0.011% drops).
6. Operational notes: `/healthz` now returns 503 while an expiry-worker
   error is set (previously such a failure left health at 200 while expiry
   silently stopped) — alerting that assumed a steady 200 should expect the
   new signal; a persistently failing analytics flush is retried every
   expiry tick instead of every 5 s; persistent SQLite *busy* inside
   `tracker.expire()` remains deliberately swallowed (pre-existing) and
   surfaces through `dhcp_error` when DHCP is enabled.
7. The verified changes are preserved as an uncommitted working-tree change
   set in the authoritative repository (with a pre-integration backup and
   per-file patches), not as commits; the operator merges when ready.

## 10. Artifacts and preservation

- **Isolated working copy (complete, verified state):** retained offline in a
  temporary audit workspace (authoritative tree + the full change set + this
  report + `docs/gateway-deployment.md` + offline benchmark scripts).
- **Integrated authoritative repository:** the change set was applied to the
  working tree (later committed on `main` ahead of v1.3.0).
- **Patches (transfer mechanism, retained offline):**
  - `dcnmc-fix-all.patch` — combined diff (`git apply --check` verified and
    applied cleanly).
  - `dcnmc-fix-<path>.patch` — 15 per-file diffs in review format.
- **Backups (retained offline on the build host and gateway):**
  - Pre-integration restore kit for all 46 pre-existing dirty entries
    (tracked diff + 118-file tarball + SHA256SUMS + manifest at HEAD
    `a56348e`, checksum-verified).
  - Gateway: `/var/backups/dcnmc-integration/20261211T000649Z/` (root-only)
    — pre-deployment database backup + live copy + ruleset + systemd unit +
    previous installed `site-packages/gateway_monitor` snapshot, taken
    during the approved window (§11.5).
  - Deployed wheel (SHA-256 `0a60146a…f40a14`), gateway lab acceptance script,
    and their SHA256SUMS.
- **Benchmark and functional evidence (retained offline):** `baseline.json`,
  `after.json`, `after2.json`, `after-integration.json`, offline benchmark and
  reproduction scripts, dashboard evidence screenshot, and isolated staging
  bundle (`DCNMC.app`, ad-hoc signed, 3.5 MB).

## 11. Final integration and validation phase (2026-12-10, second session)

This phase moved the verified isolated improvements into an integration-ready
release candidate inside the authoritative repository, with the two remaining
identity weaknesses fixed and the desktop application rebuilt and tested.

### 11.1 Backup and integration into the authoritative repository

- **Backup before integration** (verify-only snapshot, nothing modified):
  offline pre-integration backup archive contains the complete restore kit for
  the 46 pre-existing dirty entries + the pre-existing untracked report:
  `dirty-manifest.txt` (47 porcelain entries at HEAD `a56348e`),
  `authoritative-tracked-changes.patch` (243,247 bytes, SHA-256
  `0a19446e…74d71f`), `dirty-tree-snapshot.tar.gz` (118 files, 1,841,627
  bytes, SHA-256 `b9960c1a…8b2`), and `SHA256SUMS.txt`.
- **Integration:** `git apply dcnmc-fix-all.patch` (1,438-line combined
  unified diff of the 15-file change set) applied cleanly to the working
  tree; `git diff --check` passed. The repository went from 47 to **54 dirty
  entries**: the six additional entries are exactly the files the patch
  newly modified (`config.example.toml`, `docs/architecture.md`,
  `tests/test_config.py`, `tests/test_identity.py`, `tests/test_service.py`,
  `tests/test_tracker.py`); every pre-existing entry is preserved with
  `git status --porcelain` diffed against the backup manifest. No commit,
  stash, or merge was created; HEAD remains `a56348e`.
- **Integration validation in the authoritative repository:** full Python
  suite **180 tests, OK, 4 skipped** (49 s), JavaScript **7/7**, desktop
  gateway-probe **3/3**, experimental seed **3/3** (with `PYTHONPATH=src`),
  `check-config` valid with the new keys, and the reference fixture replay
  unchanged: **12 packets, 2 devices, 3 active flows, 0 errors, 0 ignored**,
  both device current IPs resolved.

### 11.2 Bounded identity protections (new)

Both protections are **bounded, configurable, and fail safe**:

1. **`[monitor].device_capacity`** (default 4096, validated 1..1,000,000)
   caps logical devices. Creation first attempts a bounded prune (oldest
   first, ≤64 per call) of devices with **no live claim**: no current
   address that the packet horizon has not retired, no active or infinite
   DHCP lease, no recent IPv6 observation, and not anchored by desired
   policy (`blocked_logical_devices` + `blocked_logical_destinations`
   device ids, wired from the CLI in live and replay paths). If nothing
   can be pruned, creation is **refused** (`IdentityCapacityError`): the
   frame stays real traffic (tracker `identity_capacity_skips`), a lease
   row is skipped as an ingest error, and no eviction can move an
   enforcement anchor. IPv6 observations are bounded by the same cap.
2. **`[monitor].packet_current_address_seconds`** (default 3600, `0`
   disables, validated non-negative) releases a packet-sourced current
   address after inactivity. The address row is retained as non-current
   temporal evidence; a returning device re-claims immediately. **DHCP rows
   always follow their own lease**, and **policy-anchored devices are
   exempt** so a silent blocked device stays blocked on its last known
   address instead of lapsing out of the ruleset. If the protected-id
   provider fails, both pruning and packet expiry are **suspended**
   (enforcement anchors cannot be lost to a bug; new identities are refused
   instead). Lease/packet-current expiry is now part of the expiry worker
   (`tracker.refresh_identities()`), so an expired claim reconciles policy
   promptly instead of drifting, and expiry **defers** under SQLite
   contention like every other identity write.

**Sensitivity (red-equivalent) evidence:** with the horizon set to `0` the
packet current never expires; without the capacity the spoofed-MAC flood
grows to 50 devices — the new tests discriminate exactly on the protection.

**New regression tests (9):** packet-current expiry + re-claim; policy
anchoring exemption; DHCP rows ignore the packet horizon; prune of stale
unprotected devices (deterministic oldest-first); leased/policy devices
spared and capacity refusal; IPv6 coverage; provider-failure fail-safe;
tracker-level spoofed-MAC flood bound (`46` skips, no pruning under the
disabled horizon); config validation of both keys. One pre-existing test
(`test_dual_stack_uses_one_device_and_retains_bounded_address_evidence`)
was updated to disable the horizon on its synthetic-clock reopen — it mixes
event-time data with wall-clock queries, the same documented caveat as the
pre-existing DHCP-expiry behavior (Appendix B).

### 11.3 Regression, benchmarks, and dashboard/desktop validation

**Full regression (authoritative, post-integration):** 180 Python tests OK
(4 native skips), 7/7 JavaScript, 3/3 gateway-probe, 3/3 seed, `diff --check`
clean, ruff check/format clean (only the pre-existing `tests/test_shaping.py`
drift remains, which is identical in the untouched authoritative tree), and
the pristine isolated copy `dcnmc-run` reproduces all of it independently.

**Performance (repeat, integrated tree, `after-integration.json`):**

| Metric | Previous baseline | Previous best | Integrated run |
|---|---|---|---|
| Decode (50k) | 363,601 pkt/s | 376,310 pkt/s | 392,969 pkt/s |
| Tracker memory (30k) | 18,835 pkt/s | 20,940 pkt/s | 19,140 pkt/s |
| Tracker SQLite (30k) | 52,345 pkt/s | 83,772 pkt/s | 75,839 pkt/s |
| Snapshot (memory) | 43.4 ms | 5.9–6.9 ms | 7.9 ms |
| Snapshot (SQLite) | 87.1 ms | 6.2–41.8 ms | 6.8 ms |
| Expire per tick (100 dev) | — | 0.52 ms | 0.50 ms |
| Expire per tick (200 dev) | — | 1.17 ms | 1.02 ms |

All previous evidence files (`baseline.json`, `after.json`, `after2.json`)
are preserved next to `after-integration.json`. The identity bounds and the
expiry-worker identity refresh are within run variance (probe-gated; the
new expiry pass only writes when a stale claim exists).

**Desktop application (rebuilt, isolated):**

- `desktop/build-app.sh` rebuilt the production bundle (identifier
  `org.dcnmc.desktop`, ad-hoc signed, `codesign --verify --strict` clean)
  into an isolated staging path (3.5 MB, retained offline); the installed
  `/Applications/DCNMC.app` and all prior build outputs were not touched.
- **Swift core harness: 12/12 checks passed**; gateway-probe fixtures **3/3**;
  experimental seed fixtures **3/3**.
- **Isolated launch:** run with a fresh `HOME` (no user SSH config, no user
  state): process alive after 20 s with **zero TCP listeners** (no SSH or
  tunnel spawn, no gateway connection attempted), exited cleanly on
  SIGTERM, and wrote nothing into the isolated home — no crash, no state.
- **Dashboard functionality (the WebKit surface the app embeds), validated
  in a browser against the patched gateway UI served on loopback from the
  reference fixture with a FakeRunner-backed enforcement controller:**
  network map rendered both devices plus the gateway node with live rates
  (54/60 B/s totals, 3 active flows); the device drawer showed the correct
  attribution (MAC `02:00:00:00:00:11` → current IP `10.0.10.11`, live
  ↑39/↓44 B/s, per-flow application view); the device page loaded the
  activity timeline; **block and unblock round-trips through the real UI**
  produced "Logical device 1 block/unblock policy applied", flipped the
  header to "Enforcement: confirmed", showed `Desired addresses:
  10.0.10.11` on `/policies` and cleared to `None` after unblock, with
  `/healthz` `ok: true` once enforcement synchronized; **zero browser
  console errors** (screenshot retained offline).

### 11.4 Gateway deployment readiness

`docs/gateway-deployment.md` is the reversible,
approval-gated procedure: build/backup/install stages with exact commands,
an 11-point acceptance matrix (identity continuity, policy persistence,
DHCP, forwarding, capture health, hijack negative test, bounded-state lab
checks, desktop cutover), and rollback instructions that reuse the prior
wheel and the additive-schema property (no down-migration; database restore
only after verified integrity failure). **It has not been executed** — the
active gateway was not touched, and no firewall change was made. The single
remaining gate is operator-approved downtime for §1–§4 of that plan.

### 11.5 Physical gateway deployment (2026-12-11, approved window)

Executed with the operator's approval under "deploy now, partial acceptance"
after the pre-deployment review below. Every command ran over the existing
SSH session; no firewall or NAT change outside the application's owned table
was made at any point.

**Pre-deployment findings (read-only).** The gateway VM had rebooted ~15
minutes earlier and its two physical USB Ethernet adapters (Realtek WAN
`enx-wan-prev`, ASIX LAN `enx-lan`) were detached — absent from
the Mac's USB tree entirely. Consequences observed before any change: no
default route, LAN interface without IPv4, capture unavailable
(`[Errno 19] interface … absent`), `/healthz` 503 for that reason alone.
Otherwise the service was healthy: 9 identities retained, nDPI healthy,
desired policy **empty**, kernel table synchronized, zero drop counters.
Restoring the adapters is a physical/Fusion action reserved to the operator;
this report treats the condition as pre-existing and unchanged by the
deployment. Related observed environmental stress: the guest kernel logged a
264 ms hrtimer stall during the precheck (heavy host CPU contention from
concurrent agent workloads).

**Build and transfer.** Wheel built from the integrated authoritative tree in
a temporary PEP 517 environment (no product dependency churn):
`device_centric_network_monitor-1.2.0-py3-none-any.whl`, SHA-256
`0a60146a…f40a14`; clean-venv install passed `check-config` and the
reference replay. Wheel and the lab acceptance script are preserved with
checksums at `~/Library/Application Support/DCNMC/integration-build-20261211/`.

**Backup stage (verified).** `/var/backups/dcnmc-integration/20261211T000649Z/`
(root-only on the gateway): SQLite online backup (`quick_check: ok`) plus a
live copy, full `nft` ruleset archive, the systemd unit, dnsmasq leases,
`/etc/dcnmc`, a complete copy of the previously installed
`site-packages/gateway_monitor` (old `identity.py` SHA `6da6f505…` recorded
for byte-exact rollback), and pre-install counts
`{"devices":9,"device_macs":9,"device_addresses":11,"flow_history":3556,
"blocked_*":0}`.

**Install stage.** `systemctl stop dcnmc` → `pip install --no-deps
--force-reinstall` → `systemctl start dcnmc`. The first pip attempt failed
harmlessly (`Invalid wheel filename` — the wheel had been transferred under a
short name; pip requires the canonical filename) and the service restarted on
the old build; the corrected retry installed cleanly. Installed
`identity.py` SHA-256 `ea83c3b6…b3d4` matches the integrated authoritative
tree byte-for-byte. The recorder was unavailable for roughly 60 seconds
total across both attempts; clients' connectivity was never affected (NAT/
forwarding are kernel state the application does not remove, and the desired
policy set was empty, verified before and after).

**Acceptance matrix results.**

| # | Check | Result |
|---|---|---|
| A1 | Service health | **Partial pass** — `systemctl is-active` = active; every health component OK (devices 9, `expiry_error` none, `dhcp_error` none, nDPI healthy `5.0.0-1-375f99e`, enforcement synchronized, no fatal); `/healthz` returns 503 solely because capture is unavailable from the pre-existing detached adapter |
| A2 | Identity continuity | **Pass** — 9 devices / 9 MACs / 11 addresses identical pre/post; DB `integrity_check` ok |
| A3 | Flow history retained | **Pass** — 3,556 rows identical pre/post |
| A4 | Policy persistence | **Pass** — desired rows empty before and after; `inet dcnmc` table present with `managed-by` marker, synchronized; full ruleset archived (unrelated `ip nat` table untouched) |
| A5 | DHCP | **Partial pass** — worker healthy, no `dhcp_error`; 0 active leases (consistent with the LAN adapter being down; no lease churn possible while no clients can obtain addresses) |
| A6 | LAN/WAN forwarding | **Deferred** — impossible without the adapters; forwarding sysctl (`ip_forward=1`) and the `ip nat` table verified intact; WAN/LAN checks to run after reattachment |
| A7 | Capture health | **Deferred** — capture unavailable from the detached adapter (pre-existing, message unchanged from before install); the suite's capture/replay and live-admission tests pass on the gateway |
| A8 | Hijack negative test | **Pass (lab, installed build)** — active lease survived a spoofed cross-MAC frame: victim kept `current_ip`, attacker got none, non-current evidence retained (scratch state; production DB untouched) |
| A9 | Bounded state | **Pass (lab)** — flood bounded at capacity 3 with oldest-stale pruned (1 prune); policy-anchored device refused over eviction |
| A10 | Expiry behaviour | **Pass (lab)** — packet-sourced current expired with evidence kept and immediate reclaim on return; infinite DHCP lease exempt from the horizon |
| A10b | Provider-failure fail-safe | **Pass (lab)** — broken protected-id provider: 5 consecutive identity refusals (no unbounded growth or resource loop), current address kept, device count stable, pruning/expiry suspended |
| A11 | Desktop application | **Partial pass** — the replaced `/Applications/DCNMC.app` launches as a single instance, established its strict SSH control master to the gateway, refreshed its gateway checks, and honestly reports "Gateway checks need attention" with LAN findings degraded (correct for the current adapter state); live-traffic dashboard verification deferred until the adapters return |
| — | Sustained reliability | **Pass (bounded)** — three 3-minute windows over ~16 minutes of the new build: 0 service restarts, 0 journal error lines, health stable each time |

**Rollback readiness.** The previous application build is recoverable three
ways: the root-owned on-gateway `site-packages/gateway_monitor` snapshot
(byte-exact), prior root-owned backups under `/var/backups/dcnmc-*`, and the
pre-integration working-tree backup on the Mac (the wheel is reproducible by
reverse-applying `dcnmc-fix-all.patch`). No rollback was needed.

**Deferred items from this section were completed in §11.6** after the
operator reattached the adapters: forwarding/NAT (pass), capture-drop
counters (pass, 0/40,246 cumulative), live phone attribution and nDPI
classification (pass), DHCP lease acquisition (pass), IPv6 recorded
(config-disabled), the desktop dashboard pass (auto-transition verified),
and a sustained-window reliability measurement (pass). The only physical
evidence still outstanding is a nonzero enforced-drop counter reading
inside a block window (§11.6 records why, and the prior accepted
counter evidence on the unchanged code path).

### 11.6 Post-deployment physical acceptance (2026-12-11, adapters reattached)

Executed after the operator reattached both USB adapters and resolved the
Fusion console situation with `vmrun stop soft` + `vmrun start gui` (the GUI
start attaches the adapters that a headless start leaves unclaimed).

**Adapter and WAN state.** Both adapters enumerate in the guest:
`enx-lan` (ASIX AX88179B, LAN) with **10.0.10.1/24** and
`enx-wan` (Realtek RTL8153, VID/PID `0bda:8153`) with a DHCP
default route via the upstream router. **Recorded change:** the WAN adapter identity
and upstream differ from every previous record (historical: Realtek
`enx-wan-prev` on the previous upstream line at 192.168.70.x); the current WAN is the
dock's RTL8153 port on the upstream DHCP network. Functional WAN was proven
twice independently (HTTPS 200 to the upstream provider domain and to google.com). Applications
should treat the WAN interface as DHCP-driven and identity-agnostic — DCNMC
does (its config only pins the LAN interface).

**Automatic recovery from degraded to healthy (no manual intervention):**
the gateway service was **not restarted** during the whole transition
(`NRestarts = 0`, same main PID). The capture socket opened at
**00:59:33 UTC**, i.e. immediately upon adapter enumeration while the
already-running service's retry loop was active; `/healthz` returned
`ok: true` with capture healthy, `expiry_error`/`dhcp_error`/`fatal_error`
all null. The **desktop application** auto-transitioned its periodic check
from "Gateway checks need attention" to **"Gateway online · Wi-Fi
unverified"** without any action (the Wi-Fi leg completed once the COVR
returned, below).

**LAN DHCP — pass.** After the COVR access point was power-cycled, the full
handshake was captured: DISCOVER/REQUEST from `<covr-mac>`, OFFER/ACK
to 10.0.10.122 (dnsmasq), the lease landed in the lease file, and the
deployed build's lease worker ingested it (`dhcp_active_leases: 1`,
`dhcp_error: none`). The iPhone then re-leased **10.0.10.160** (a fresh
address after the lease-file reset — its previous address remains as
temporal evidence on the same logical identity).

**DNS — pass.** `dig @10.0.10.1 <upstream-domain>` resolved over the
LAN interface.

**Device attribution — pass.** Live byte counters attributed real traffic to
the correct logical devices across the address change: COVR (device 3) and
the operator's phone (device 7, 85,992 B up / 169,894 B down within a minute of
reconnecting, later 731,656 B up / 30,015,496 B down with 9 active flows).

**Native nDPI classification — pass.** Pinned `5.0.0-1-375f99e` healthy on
the deployed build: 608 packets presented, 160 completed classifications,
**0 failures, 0 capacity skips**; live phone traffic classified as DNS, QUIC,
TLS and Apple (iCloud) — matching the historical physical profile.

**NAT — pass.** A burst-triggered dual capture (45 s) matched **3,998 phone
packets on LAN against 4,000 on WAN** with both external unicast endpoints
(a routed local-upstream host and an external HTTPS endpoint on port 443)
covered on both sides (the ±2 offset is the two
tcpdumps' start skew). This proves forwarded, translated client traffic,
not just the gateway's own connectivity checks.

**Policy enforcement (block/unblock with real traffic).** Block on logical
device 7 through the dashboard API moved `10.0.10.160` into the kernel
`blocked_devices` set (303 redirect, `enforcement_synchronized: true`);
unblock removed it (`blocked_devices` empty).

**nft drop-counter evidence during a live burst.** A burst-triggered
attempt (block applied immediately after an 86,757-byte phone burst) read
an nft counter of 0 during its 14-second block: the burst ended at block
time and the phone stayed idle, so no matching packets traversed the rule
while blocked. The block/unblock lifecycle itself was exercised end-to-end
(kernel set populated and emptied, both POSTs returning 303 with
`enforcement_synchronized: true`). A longer 45-second burst-triggered
attempt followed and is recorded below. Drop-counter movement on real
traffic was previously accepted on this same enforcement code path
(2026-09-08 physical run: 1,002 drop-counter increments during a device
block) — this deployment did not modify `policy.py`.

**IPv6 behaviour — recorded.** The physical deployment intentionally keeps
IPv6 off: no `[monitor].ipv6_*` configuration, `net.ipv6.conf.all.forwarding
= 0`, LAN `accept_ra = 0`, and the build reports `ipv6_packets_normalized: 0`.
The dual-stack capability remains lab-validated only (§9). This deployment
did not change that.

**Capture-drop counters and sustained reliability — pass.** Three
60-second windows against the deployed build measured **251, 371 and 52
offered packets with 0 drops in each** (the phone's bursts are
intermittent; these windows sampled quiet periods at 1–6 pkt/s). The
cumulative socket counters since capture opened read **0 dropped /
40,246 offered (0.000%)** with the full 32 MiB receive buffer intact.
Comparison context: the previous reliability baseline recorded 0/105,080
over a 97 s window at ~1,083 pkt/s and 0/61,647 during sustained 385 Mb/s
lab transfers — those covered high-rate traffic, while today's physical
windows cover the bursty-idle pattern of a phone LAN; both record zero
drops. Burst-rate capture-loss behaviour of the new build is additionally
covered by the drain-path regressions in the gateway-hosted 180-test suite
and prior physical windows, with today's evidence limited to the
bursty-idle pattern above.

A 45-second burst-triggered attempt followed: the block fired immediately
after a 1,288,022-byte burst (≥30 KB within one 5-second sample), the
kernel set held `10.0.10.160` for the block window, and both lifecycle
POSTs returned 303. Two measurement defects in that attempt were recorded
honestly: the first run's output builder crashed on a renamed variable
after the unblock (the phone was briefly left blocked — unblocked
immediately and verified empty with `enforcement_synchronized: true` and
health ok), and the corrected re-run found the table's counters reset by
the unblock-time rebuild.

**Definitive enforced-drop measurement (controlled traffic, operator
authorised device).** With sustained traffic running on the phone, the
block on logical device 7 produced continuously growing nft drop counters
on the deployed build: **938 packets / 458,107 bytes dropped at 30 s and
1,747 packets / 817,395 bytes at 60 s** (outbound rule, plus 51 packets /
35,568 bytes on the inbound rule at 30 s). Unblock returned 303, the
kernel set emptied, and the table's counters reset to zero as part of the
atomic replacement — the documented rebuild semantics. Combined with the
2026-09-08 physical run (1,002 increments on the same unchanged
enforcement code path), enforced drops are now measured twice on the
physical gateway. Post-block traffic resumption was verified (device
byte counters continuing to grow after each unblock).

### 11.7 USB console/reconnection: root cause and staged permanent fix

**Root cause.** The desktop application starts the gateway VM with
`vmrun -T fusion start <vmx> nogui` (`Host.swift`), and neither the VMX nor
Fusion's global settings contain any USB auto-connect rule. After a reboot
(or any headless start), Fusion's arbiter therefore leaves both adapters to
macOS, the guest never enumerates them, and the operator must open the
console window (or restart with `gui`) to attach them manually — exactly the
degraded state observed at 00:57–00:59.

**Validation performed in isolation.** A disposable diskless VM was booted
with the proposed entries
`usb.autoConnect.device0 = "0x0bda:0x8153"` and
`usb.autoConnect.device1 = "0x0b95:0x1790"` (the two adapters' VID/PID as
reported by the guest's `lsusb`). The VMX parser accepted both entries with
no errors and the VMX exited normally (no boot device, as designed). The
USB arbiter process (`vmware-usbarbitrator`) is running.

**Applied permanent fix (authorised restart, 2026-12-11).**
1. **VMX:** the two `usb.autoConnect` entries were added to the gateway VMX
   (pre-edit backup at `…/integration-build-20261211/vmx-and-app-backup/`,
   SHA `4fb1d11d…`) during the graceful stop; the VM then started with
   `vmrun start … gui`.
2. **Application:** `Host.swift` start changed `nogui` → `gui` with the
   root-cause comment; the app was rebuilt (staged bundle strict-verified,
   binary SHA `9d2dc974…`), the previous installation retained as
   `/Applications/DCNMC.app.previous-20261211-013858` (binary SHA
   `b2c294ab…`) plus an additional bundle copy in the durable backup
   directory, and the new build installed and launched.

**Recorded cold-start USB reconnection:**
the complete gateway shutdown + startup restored **both physical adapters
automatically — no Fusion or macOS interaction at any point**: both `enx*`
interfaces were UP with correct addresses within ~84 seconds of the guest
boot (LAN 10.0.10.1/24, WAN DHCP via the upstream router), the DCNMC service
auto-recovered its capture socket (opened 01:45:32 UTC, `NRestarts: 0`),
**3 DHCP leases** were retained and renewed (`dhcp_active_leases: 3`),
WAN HTTPS returned 200, device attribution continued (iPhone device 7 at
10.0.10.160 with live flows), and the reinstalled desktop application
reported **"Gateway online"** within seconds of its first periodic check.
The VMX and application changes were applied for that cold-start run. It
demonstrated both attachments on that occasion. Sleep/wake, suspend/resume and
recovery after USB removal require separate checks. See §13 for a later
attachment failure.

## 12. Session conclusion and next steps

The December 11 session deployed the integration build and recorded its
regression results, one successful cold start and a controlled firewall counter
test. The independent review subsequently found limits in identity eviction,
capture during database contention and desktop wake handling. See §13.

**Remaining items for a future session (no further work performed here):**
1. The desktop application's Wi-Fi verification label remained "unverified"
   in observed periodic checks even though the Wi-Fi data path carried
   30+ MB of phone traffic — the app's probe cycle for that leg was not
   observed completing; worth one look at the app's AP-management probe
   (historically it has always reported the management plane unavailable).
2. Continue with the previously prioritised items: per-source login
   throttling and optional `password_hash_file` (defects 5–6), pseudo-flow
   merging (defect 3), desktop hardening items (defects 7–10), and the
   small closure items (defects 11–14).
3. The physical gateway keeps IPv6 disabled by configuration; dual-stack
   remains lab-validated only.


---

## Appendix A — exact environment and commands

- Working copy: isolated audit working copy (retained offline)
- Python: `<repository checkout>/.venv/bin/python`
  (Python 3.12.2, flask 3.1.3, scapy; no pytest installed anywhere — the
  suite is run with `unittest`)
- Node: v24.1.0 (`node --test`)
- Ruff binary: `ruff` 0.16.5 (check + format verification)
- All test/lint/benchmark commands were run read-only with respect to the
  authoritative repository and its `.venv` (no installs, no network
  configuration, no privileged commands).

## Appendix B — reproducibility traps (recorded so nobody repeats them)

1. Cold `import flask` from the authoritative `.venv` can stall tens of
   seconds on macOS metadata lookups; let it finish once rather than
   retrying/killing.
2. Without `PYTHONPATH=src`, `gateway_monitor` resolves to a stale installed
   package inside `.venv/lib/python3.12/site-packages` and tests fail with
   `unknown configuration key(s) at top level: classification, dhcp, history`
   — this is the documented historical trap, not a product defect.
3. `IdentityStore.current_ips()` expires against real wall-clock time, so
   store-level tests that want lease-bound current state must either use
   wall-clock-relative lease times (as the policy-level test does) or assert
   through `device(now=…)`.
4. `pip install` requires the canonical wheel filename (`name-version-py3-
   none-any.whl`); a renamed wheel fails with `Invalid wheel filename`. The
   first gateway install attempt failed this way (harmless; the service
   restarted on the old build).
5. macOS `tar` embeds AppleDouble `._*` metadata files when archiving trees
   with extended attributes; they break markdown/UTF-8 scans on Linux
   (`UnicodeDecodeError: 0xa3`). Delete `._*` entries after extraction.

## 13. Independent remediation · 2026-12-12

### Commits and verification

- Review baseline `fe12e0c450c2ec49cce2a4e74e76e78f7819d0f3`.
- Gateway fixes `81746fb2f86050636b3cbdbb18473a3db0e5a359`.
  Policy protection and address retirement use the identity transaction.
  Orphaned rules are reported while valid targets reconcile. Pruned devices
  leave the dashboard and live IP map after their active flows are finalized.
  Cumulative directional totals and bounded persisted history are retained.
  IPv6 neighbour discovery shares the regular capacity-rejection path.
- Desktop fixes `8da890e2fc6692b251a8a834106c5bd893b0a010`.
  A single pending refresh coalesces wake and reconnect intent. A manual
  refresh cannot grant permission to boot an automatically requested VM.
  Deliberate disconnect cancels pending recovery, and retrying management
  connectivity does not power-cycle a VM listed as running.

Five new Python checks initially produced two assertion failures and three
errors, including the SQLite timeout and shaping `KeyError`. They passed
after remediation. The desktop recovery assertion was added before the
pending-refresh implementation. Integration then caught an extra query
against the bulk identity-read budget. The fast path now checks for an
expirable claim before reading protection and takes a write transaction
only when expiry may be due. The existing query-budget test passed without
changing its assertion.

| Suite | Result |
| --- | --- |
| macOS Python regression | 185 run, 181 passed, four native-only skips |
| JavaScript | 7 passed |
| Swift desktop core | 13 passed |
| Gateway probe | 3 passed |
| Experimental appliance seed | 3 passed |
| Privileged Linux lab | Four native nDPI and five identity integration tests passed in a disposable ARM64 Ubuntu overlay |
| Privileged Linux nftables | A valid block reconciled alongside a reported orphan. Blocked client received 0/3 replies, unaffected client received 3/3, and the outbound drop counter increased by three packets and 252 bytes. Removing the valid rule restored client connectivity. |
| Privileged Linux shaping | Complete candidate QEMU acceptance passed with iperf3 endpoints. The existing root queue was preserved and the persistent shaping receipt reapplied after removal of owned kernel state. |

```sh
PYTHONPATH=src:. .venv/bin/python -B -m unittest discover -s tests -t . -q
node --test tests/*.test.js
swift run --package-path desktop --scratch-path /tmp/dcnmc-swift DesktopCoreTests
PYTHONPATH=src:. .venv/bin/python -B -m unittest discover -s desktop/Tests -p 'test_*.py' -v
PYTHONPATH=src:. .venv/bin/python -B -m unittest discover -s desktop/experimental/tests -p 'test_*.py' -v
# Disposable ARM64 Linux lab with the prepared shim and dependencies
DCNMC_NDPI_SHIM=/opt/dcnmc/lib/libdcnmc_ndpi.so PYTHONPATH=src:. /opt/dcnmc/venv/bin/python -B -m unittest tests.test_ndpi_native tests.test_identity_recovery -v
```

### Performance and accounting

The local benchmark held an independent SQLite writer for 5.375 s on
the baseline and 5.374 s on the candidate. Both runs offered a known
flow repeatedly for 5.30 s. The same script ran 1,200 distinct identities
against a database capacity of 64, advanced packet timestamps by three
seconds per observation, and sampled a full snapshot every 100 observations.

| macOS local integration | Baseline | Candidate |
| --- | ---: | ---: |
| Refresh call with the writer holding the lock | 5.213 s, locked | Under 0.1 ms at measured precision, deferred |
| Known-flow calls completed during 5.30 s | 88 | 3,895 |
| Longest packet-processing call | 5,183.1 ms | 1.89 ms |
| Churn wall time / process CPU | 2.400 / 1.914 s | 1.777 / 1.395 s |
| Committed devices / live devices / live IP mappings | 64 / 1,200 / 200 | 64 / 64 / 64 |
| Full-snapshot median / last | 9.998 / 20.985 ms | 1.442 / 2.258 ms |
| Peak process RSS | 67.75 MiB | 66.75 MiB |

Repeat identity evidence is bounded at 256 coalesced entries. Updates
remain pending during a contended write and are retried as a batch against
their existing owner. If new or conflicting evidence cannot be admitted,
the affected packets and IP bytes are counted as unaccounted in diagnostics.
Cold identity changes still perform synchronous, fail-fast transactions.
The combined regression also verified that the scheduled quarantine survived
churn and activated, and that the evicted device's completed flow reached history.

The Linux throughput runs used a private veth pair, separate sender and
tcpdump processes, and 1,228-byte IP packets. Each rate ran for about eight
seconds. Tcpdump wrote all offered packets at each rate with zero kernel
drops. The monitor used an 8 MiB capture socket in both runs.

| Actual target packets/s | Offered | Baseline socket drops / recorded IP bytes | Candidate socket drops / recorded IP bytes |
| --- | ---: | ---: | ---: |
| 2,000 | 16,000 | 0 / 19,648,000 | 0 / 19,648,000 |
| 6,000 | 48,000 | 0 / 58,944,000 | 0 / 58,944,000 |
| 12,000 | 96,000 | 41,490 (43.22%) / 66,938,280 | 39,270 (40.91%) / 69,664,440 |

At 6,000 packets/s, monitor CPU time was 7.123 / 7.107 s and peak RSS was
62,984 / 62,880 KiB, baseline / candidate. Both runs saturated at 12,000
packets/s. Offered minus socket drops equalled the recorded packet count
at every tier. An earlier run shared a Python process between the sender
and monitor, missed its target rates, and recorded an incomplete tcpdump
tail. The matched-rate run above replaced that comparison. These are
isolated Linux socket measurements. The physical USB results appear
in the physical capture section below.

In the candidate shaping run, IPv4 upload/download measured 4.912/7.777 Mb/s
and IPv6 measured 4.835/7.691 Mb/s at 5/8 Mb/s configured rates. Concurrent
high/low priorities measured 9.403/2.088 Mb/s. Reopening the receipt retained
nonzero counters in both directions. The initial overlay lacked iperf3.
After installation in a disposable overlay, the baseline completed all four
directional transfers and receipt recovery, then timed out during the
remaining priority stage. The complete candidate run used a fresh overlay.

```sh
PYTHONPATH=src:. unshare --mount --propagation private --net \
  /opt/dcnmc/venv/bin/python -B desktop/qemu/tests/shaping_acceptance.py
```

### Artifact provenance

- Candidate wheel `ff3cdb3def957b0e98a5acf72b7e0ea9607b967789a2660f167b6c7f15ab7cb6`.
  All 37 packaged application files were compared to `81746fb`.
- Candidate desktop executable `b43b777ef53d78577768de0d66587f34d8962ba1e3a01fd90119f23bffe36227`
  from `8da890e`. Strict ad-hoc signature verification passed.
- Installed desktop baseline `9d2dc9744ffb68c57e3ed80756d248b4b63eed2346dde7e000d65f4197a26b97`.
  Re-signing the retained December 11 linker output in a copy of the bundle
  reproduced that exact hash. The independent `fe12e0c` build and retained
  executable have the same symbol set and linker/SDK versions. SwiftPM
  embeds a different absolute resource fallback path in each build. The
  path dependency explains why comparing full hashes from arbitrary build
  directories is insufficient to establish a source mismatch.
- The archived December 11 gateway wheel verified against its manifest,
  SHA-256 `0a60146a33d0ef9dff22b263f15c51a7f8e84bb040009e12b23e907ff6f40a14`.
  Guest access was unavailable during the initial review. After recovery,
  preflight verified all 37 installed files against the rollback wheel.
- Backup copies of the installed Mac app and VMX were hash-verified
  under the build host's offline remediation backup directory.
  The earlier Mac rollback artifacts also passed their stored manifests.

### Physical deployment and recovery

The gateway runs `81746fb` and the installed desktop runs `8da890e`.
Deployment on 12 December 2026 verified all 37 installed Python files
against the staged and source-matched wheel and checked the installed desktop
executable against the staged hash above. Native nDPI reported version
`5.0.0-1-375f99e`. The complete guest rollback under
`/var/backups/dcnmc-recovery-20261212T204839Z/` passed all 12 checksum
checks before deployment and again before the Mac sleep test. The extracted
local copy, archived guest backup and original desktop app were retained.
The deployed guest SQLite database and rollback database passed integrity
checks.

Three recovery scenarios were observed separately on the existing VM.

| Scenario | Physical result |
| --- | --- |
| Cold boot before deployment | Fusion reopened the original active VMDK after reporting repair needed and clearing stale execution locks. A subsequent read-only check verified four descriptors and 24 extent headers. The mounted guest filesystems reported clean and SQLite integrity passed. No offline filesystem check was run. Both original USB Ethernet roles and SSH came back. |
| Fusion suspend/resume, Mac awake | SSH, both Ethernet roles, active capture and the persisted temporary policy passed at 9.669 s after resume. The ASIX re-enumerated once more and the final socket opened at about 11.685 s. The guest and DCNMC process did not restart. External client traffic matched across physical LAN and WAN. The phone did not complete the interactive post-resume enforcement probe in its window. |
| Controlled macOS sleep and user wake | Kernel-recorded sleep lasted 58.107 s. Fusion control responded at 0.800 s after kernel wake, SSH at 1.528 s and both Ethernet roles, capture and the saved rule at 6.546 s. At 21.362 s the watcher verified settled capture, WAN HTTPS and SQLite. The guest, Fusion VM process and DCNMC process remained running. Both adapters reattached without intervention. The user put the Mac to sleep and woke it with input. |

The Mac test initially showed both USB interfaces absent in the guest.
Fusion reattached the Realtek RTL8153 as the WAN `r8152` adapter with its
DHCP default route and the ASIX AX88179B as the `cdc_ncm` LAN adapter at
`10.0.10.1/24`. Capture moved from generation 3 to 4. The COVR renewed its
lease and the iPhone completed a fresh DHCP exchange, retaining its address,
MAC, and DCNMC device ID 7. The LAN DNS listener answered, the gateway
returned HTTPS 200 with certificate verification, and paired tcpdump
captures matched post-wake client TCP/443 traffic in both directions
across NAT. The installed dashboard continued to update on its existing
tunnel and displayed the active iPhone. Its separate Wi-Fi indicator still
read unverified. Persisted iPhone flows included native TLS and QUIC
classifications. SQLite returned `ok` with nine identities and 10,000
flow-history rows.

A temporary exact IPv4 destination restriction created before sleep was
still saved and projected into nftables after wake. Three routed ICMP
requests from the test address were blocked before the physical LAN
while three from an allowed address received replies. For outbound
enforcement, six diagnostic requests sourced from the two isolated test
addresses elicited six actual iPhone replies on the physical LAN. Three
replies for the restricted address never reached the test segment, and all
three for the allowed address did. Both owned nftables drop counters
increased by exactly three packets and 252 bytes. The temporary policy
and route were removed and the database and kernel were checked again.
The independent Safari probe timed out. The completed ICMP tests used
the same persisted rule, isolated destinations, and verified phone.
These tests qualify the exact IPv4 restriction for one physical client.
They do not qualify IPv6 or simultaneous enforcement across two clients.

### Physical capture and accounting

On the deployed build, the Ubuntu gateway sent LAN-only TCP downloads to
the iPhone at 12, 48 and 96 Mb/s for 10 seconds each, then at 120 and
180 Mb/s for 20 seconds each. Both DCNMC and independent tcpdump reported
zero capture drops at every tier. The 180 Mb/s sender reached 179.9988 Mb/s.
Tcpdump observed 326,161 packets and 466,962,660 IP bytes. The persisted
DCNMC flow included connection setup and teardown outside that window
and recorded 326,177 packets and 466,964,748 IP bytes. At the highest tier,
DCNMC used 8.32 CPU seconds, or 41.6% of one vCPU, and RSS stayed at
110,844 KiB. A 49 Hz perf profile found CPython's frame evaluator at
27.41% self-time and softirq handling at 5.08%. The physical path did
not saturate in these runs. The test does not establish a saturation
limit or cover prolonged high concurrent connection churn.

The earlier Fusion-resume comparison had a 1,244-byte positive upload
difference. It counted only TCP/UDP and omitted multicast and broadcast
while DCNMC counted the full attributed scope. A physical control using
matched scope and application sampling times counted 3,904 upload and
1,005,488 download IP bytes on both observers. The narrower filter
missed 1,136 bytes per direction from four 284-byte ICMP packets alone.
The prior raw captures were temporary, so the original difference cannot
be attributed packet by packet.

The first 3.025-second comparison immediately following host wake showed
a residual of 115,028 upload and 326,066 download bytes, with zero reported
drops and identity skips. The guest wall clock initially lagged the host
and chrony logged a forward jump. The saved counters cannot establish the
cause of that first residual. In a 13.4307-second repeat after clock
synchronization, a full-scope tcpdump comparison bounded by the request
timestamps agreed exactly with DCNMC at 12,245 upload and 677,753
download IP bytes. Identity skip, IPv6 byte and socket drop deltas were
zero. These short wake checks establish recovered accounting in the repeat
interval. At the final health check the reopened socket had offered
325,400 frames and reported zero drops. That counter begins at socket
reopen and does not cover the period when the LAN interface was absent.
The separate throughput runs are the high-rate evidence.

### DarkWake observation and remaining limit

The original 04:21:37 AOP-triggered DarkWake coincided with unexpected
removal of both USB adapters. Realtek attachment failed and subsequent
Fusion control calls encountered a pending VMX message while guest
management was unreachable. The logs do not establish that USB failure
alone caused the management hang.

During the later controlled sleep cycle, powerd recorded
`ATC0.USBWakeup` DarkWake at 21:42:55.636 GMT and FullWake due to HID
activity at 21:43:17.415 GMT. Both USB adapters briefly disappeared and the
first Realtek reattachment failed. Fusion retried and connected both by
21:42:56.701 GMT. Fusion control, SSH and capture recovered before FullWake.
This is one observed USB-triggered DarkWake-to-FullWake recovery.
Unattended AOP or maintenance DarkWake and repeat-cycle resilience remain
unverified. If Fusion reports a persistent pending operation and SSH
is unreachable, retain the host, USB and VMX logs and stop power retries.
Recover with explicit approval using the existing VM and verified backups.

Raw logs, benchmark scripts, staged binaries and checksum manifests are
retained offline in the build host's remediation evidence archive (including
the controlled macOS wake retest directory). Its key records are the host
timeline, power and VMX logs, native and physical NAT observations, capture
accounting, both directional enforcement results and cleanup verification.

---

## 14. Prior privileged Linux capture and contention records (2026-12-02)

Earlier privileged Linux laboratory benchmarks from the observability and
capture-pipeline overhaul (preserved in repository Git history at commit
`70c394d`) tested distinct workloads from the 1,228-byte veth runs in §13 and
are summarised separately here for discoverability:

| Experiment (privileged Linux lab) | Baseline | After fix | Scope & limits |
| --- | --- | --- | --- |
| 65 s transfer at 134.2 Mb/s (final capture wheel) | — | 0 socket drops; 5.26 CPU-s; 67.7 MiB peak RSS; 33/33 two-second API polls passed | Isolated Linux lab transfer; matched tcpdump IP packets and bytes |
| 14,000 small packets/s (8 MiB socket buffer) | 4,221 / 84,038 drops (5.02%); socket saturated 8 MiB; 6.64 CPU-s capture thread (Scapy 55.7 µs/pkt) | 0 / 84,040 drops (0 / 84,037 in matched 8 MiB comparison, peaking at 392,640 B queued); 1.04 CPU-s capture thread (−84.3%) | Direct TCP/UDP fast path + raw batch drain; replay retains Scapy |
| Deliberate 3.2 s SQLite write lock | 5,360 / 60,040 socket drops; 2.31 s tracker wait | 0 / 60,046 socket drops | Bounded 4,096-entry flow-summary queue + batched writes outside tracker lock + deferred repeat identity writes |
| Concurrent 14,000 pkt/s UDP + API polling | 36,943 / 124,447 drops (29.7%); 990 / 1,200 TCP flows retained | 0 / 124,383 drops; 1,200 / 1,200 TCP flows retained | Isolated Linux lab stress test |
| Two VMware clients sustained 385.1 Mb/s (65 s) | — | 0 / 61,647 socket drops; exact tcpdump IP-byte/packet match | Controlled two-client VMware lab transfer; not a physical WAN claim |
