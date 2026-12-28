# v1.2 Ubuntu gateway acceptance — 2026-09-08–09 UTC

Branch `v1.2-ndpi`; deployed implementation **`00eb4e7`**, package
**`1.2.0.dev0`**. This record supersedes the gateway-pending status of the
[development checkpoint](acceptance-v1.2-development.md). The released baseline
remains v1.1.0 `c29c706`; no merge or release tag was made.

## Platform, dependency and installation

**Privileged Linux gateway validation:** Ubuntu 26.04 LTS, aarch64, on the
existing gateway VM. The physical interfaces, AP, upstream router and Mac
network configuration were preserved. WAN default remains via `192.168.70.1`
on the physical USB WAN interface (`enx-wan`); LAN remains `10.0.10.1/24` on
the physical USB LAN interface (`enx-lan`).
Management `enp2s0` does not supply the Internet default.

Installed nDPI tag **5.0**, source commit
**`375f99ef9fb4999d778b57bbeece171b3fa9fba6`**; the installed library reports
**`5.0.0-1-375f99e`**. Built on the gateway with GCC, installed at
`/opt/dcnmc/ndpi`, with adapter
`/opt/dcnmc/ndpi/lib/libdcnmc_ndpi.so` and reference tool
`/opt/dcnmc/ndpi/bin/ndpiReader`. `ldd` confirms the adapter resolves the sibling
`libndpi.so.5` from that installed prefix, plus libc/libm. Bundled upstream
crypto was used; no new runtime libgcrypt dependency. Native flow struct size:
1,208 bytes. LGPL-3.0-or-later and component notices are retained under
`/opt/dcnmc/ndpi/share/licenses/ndpi`; original DCNMC code remains MIT.

The apt transaction requested `build-essential autoconf automake libtool
pkg-config libpcap-dev git python3-venv tshark` with `--no-install-recommends`.
The before/after package inventory shows **48 additions and one update**:
build-essential `12.12ubuntu2.26.04.2`, autoconf `2.72-3.1ubuntu2`, automake
`1:1.18.1-3build1`, libtool `2.5.4-9`, pkg-config `2.5.1-4`, libpcap development
headers `1.10.6-1ubuntu1`, GCC/G++ 15.2 and their build dependencies.
`libbz2-1.0` changed from `1.0.8-6build2` to `1.0.8-6ubuntu0.1`.
Git `1:2.53.0-1ubuntu1`, Python venv `3.14.3-0ubuntu2` and tshark `4.6.4-1`
were already installed. Exact transitive versions are retained in the private
backup's `packages-delta.json`. Apt's needrestart restarted the still-v1.1
DCNMC service and packagekit; DCNMC recovered normally before deployment.

The deployed wheel was built from `git archive 00eb4e7`, archive SHA-256
`7d18c17baa6a696d590513ab1b3a65461dc1b69a39022454be0bf20aae4dd5c3`.
Installed into the existing `/opt/dcnmc/venv` with `--no-deps`; no new Python
runtime dependency. Source is `/opt/dcnmc/source`, with `DEPLOYED_COMMIT`.
Native-enabled **128 tests passed, zero skips**, under Ubuntu ARM64/Python 3.14;
Ruff lint and formatting passed. Build/test/reference logs are retained on the
gateway. The separate GitHub Ubuntu amd64 job was not dispatched.

## Backup, additive migration and rollback

Root-only backup: **`/var/backups/dcnmc-v1.2/20260908T174653Z`**.
`/var/backups/dcnmc-v1.2/current` contains this path. Preserved:

- Online SQLite `state.db`, and stopped-writer `state.pre-migration.db` taken
  immediately before cutover; both pass `PRAGMA integrity_check`.
- Existing `config.toml`, systemd service and existing drop-ins, dnsmasq config,
  source and complete v1.1 virtualenv; previous installed source also remains
  at `/opt/dcnmc/source.pre-v1.2`.
- Initial health, package inventory, routing, full nftables JSON, deployment
  results, and an executable-by-Python `rollback.py` procedure.
- `state.pre-restart.db` taken after graceful shutdown for the history check.

Migration added `flow_history` and its indexes to the real database. Assertions
against the cutover backup retained all three device IDs/stable IDs/first-seen
values/aliases, three MAC associations, five address-history rows and two
hostname rows. All four policy tables were unchanged; the real baseline had
**no restrictions**, so migration of nonempty policies is additionally covered
by automated tests. A fourth logical device appeared for a MAC absent from the
backup; no original identity was lost. It is not evidence of cross-MAC identity
merging. The test phone remains logical device 1 at DHCP `10.0.10.142`, with its
prior `.140 → .141 → .142` history intact.

Preexisting TOML sections were compared for equality after adding enabled
classification and history settings (4,096 native states, 64 packets/flow,
seven days/10,000 rows). Existing systemd hardening remains; only the
`20-ndpi-privacy.conf` drop-in adds `LimitCORE=0`. The service remains a non-root
DynamicUser with `ProtectSystem=strict` and its existing network capabilities.

Rollback preflight ran the preserved v1.1 interpreter (reports `1.1.0`),
validated its original config, checked both database backups, source/virtualenv
presence and rollback syntax/conflict guards. The retained procedure stops
DCNMC, preserves the failed installation, restores v1.1 source/venv/config/unit
and pre-migration SQLite, removes the added privacy drop-in, then starts v1.1.
The unused native prefix may remain. **A full destructive restoration was not
exercised**, because deployment passed. Rollback returns to the cutover state
and therefore discards later policy/identity/history changes; take a fresh
current backup before invoking it. On this gateway, the exact command is:

```sh
sudo python3 /var/backups/dcnmc-v1.2/20260908T174653Z/rollback.py
curl --fail http://127.0.0.1:8080/healthz
```

## Live classification, health and restart

Before the acceptance restart, the same process had handled **303,654 packets**
with 303,654 normalizations, zero normalization errors, zero native failures,
zero capacity skips, and no automatic systemd restarts. Health reported nDPI
`5.0.0-1-375f99e`, 2,126 completed classified and 250 completed unclassified
flows. Storage, DHCP and enforcement were healthy and synchronized. About
111 MiB systemd MemoryCurrent was observed; this is a snapshot, not a memory
bound or performance benchmark.

Real completed evidence included TCP TLS/Apple, TLS/Dropbox and generic TLS;
UDP DNS, NTP and mDNS; QUIC/Apple, QUIC/AppleiCloud, QUIC/Instagram and generic
QUIC. Unknown TCP and UDP remained explicitly unclassified. These are upstream
protocol labels, **not proof of human application activity**. Some upstream
labels (for example HTTP/RTSP) were not independently established as the user's
actual application and are not promoted into claims. Generic QUIC, private
relays and partial TLS confidence remain visible without invented specificity.

An inspected snapshot contained 611 completed rows with both a DNS name and a
separate nDPI application field. DNS evidence does not supply the nDPI label.
The health counters are process-local lifecycle/write counters, not the count
of currently retained rows; history retention and upserts explain differences.

The real service was gracefully stopped and restarted. All **2,379 completed
rows** captured after shutdown survived **byte-for-byte unchanged**, including
classification, DNS context, device ID and observed per-flow client IP. Every
historical row had a client IP. A classified history detail URL still rendered
the saved IP and protocol after restart. Live counters/native states reset as
designed; history remained available and the service returned healthy.

A temporary logical destination restriction for device 1 and reserved
`198.51.100.99` was set through the existing CSRF-protected HTTP form. Its SQLite
policy and nftables concatenated element `10.0.10.142 . 198.51.100.99` survived
the restart. It was then removed through the same form. Original empty policy
state was asserted after cleanup.

## Control and routing regression

**Privileged Linux gateway validation, isolated network namespaces:** the
installed v1.2 package controlled real kernel forwarding between an ephemeral
veth client and an HTTP server in separate namespaces. Assertions passed for baseline forwarding,
one exact destination blocked while another remained reachable, whole-device
blocking, SQLite policy reopen/reconcile, and removal restoring connectivity.
A controlled dnsmasq-format lease transition `.11 → .12` retained one logical
device/two address records and moved the blocked set to `.12` alone. This was a
controlled lease observation, not a physical DHCP negotiation.

A foreign `inet dcnmc` table was rejected without any ruleset change. An
unrelated sentinel table survived every reconcile. Namespace processes and
interfaces were removed automatically; host network configuration was untouched.
Production `ip nat` structure, including handles, compared equal to its backup
with only moving traffic counters excluded. Physical WAN routing was unchanged.

**Privileged Linux physical gateway:** logical device 1 was blocked/unblocked
through the existing CSRF-protected HTTP form while spontaneous phone traffic
was present. LAN/WAN header captures correlated packets by destination, IPv4
ID/length, transport, source port and TCP sequence across source NAT:

| Phase | Phone outbound LAN packets | Matching WAN packets |
| --- | ---: | ---: |
| Allowed, 12 seconds | 91 | 91 |
| Blocked, 20 seconds | 907 | 0 |
| Unblocked, 20 seconds | 564 | 564 |

The application's nftables drop counters increased by 1,002 during the block.
After unblock, 481 reply packets reached the phone. The LAN reply count also
counts gateway-local traffic, so it is not used alone as proof of forwarded
Internet connectivity. All temporary policies were removed, and the original four empty
policy tables were verified. This establishes current-DHCP physical control,
NAT and restored packet connectivity; the controlled namespace test separately
establishes behavior across an address transition. No human-confirmed YouTube
workload or new physical DHCP transition is claimed.

## Packet and upstream reference comparison

**Fixture/PCAP replay on Ubuntu ARM64:** the eight-packet synthetic fixture
again produced HTTP/DPI, DNS/DPI and high-port UDP Unknown. `ndpiReader -d -v 2`
agreed; tshark independently confirmed the exact IP-byte counts recorded in
[development validation](acceptance-v1.2-development.md#controlled-reference-comparison).
Reader frame counts exceed IP counts by 14 Ethernet bytes per packet.

**Privileged Linux physical capture, followed by PCAP/local integration:** a
20-second private LAN capture contained **5,961 packets**, all normalized,
with **zero tcpdump kernel drops**. The capture includes 46 backwards packet
timestamps, which the existing deterministic replay deliberately ignores.
Independent tshark sums using that same event-time filter matched DCNMC exactly:
1,258 upload packets/403,620 IP bytes and 4,657 download packets/5,984,992 IP bytes.

Reprocessing that same capture with live timestamp semantics and the installed
native backend retained **all 5,961 packets, zero ignored**. Independent tshark
sums then matched **1,304 upload packets/410,753 bytes** and **4,657 download
packets/5,984,992 bytes**. Native health remained good with no failures. This
separately verifies the live path's clock-clamping behavior; it does not claim
an unfiltered raw PCAP total is always equal to event-time replay totals.

DCNMC and pinned ndpiReader agreed on protocol-group counts for 93 TCP/UDP
flows:
43 DNS, 17 TLS/Apple, six generic QUIC, five QUIC/AppleiCloud, four each
TLS/AppleiTunes, IMAPS and Unknown, three QUIC/Apple, two each QUIC/AppleiTunes,
TLS and Dropbox, one TLS/AppleStore. Reader additionally reported five ICMP
flows; DCNMC accounts their packet metadata but only reconstructs TCP/UDP flows.
The reference shares the same nDPI engine, so agreement validates integration,
not independent application ground truth. Replay released all native states at
EOF; no normalization/classifier failures occurred.

Ubuntu denied tshark direct access inside the root-only backup directory;
feeding an already-open capture through stdin worked without weakening its
sandbox. Initial acceptance-helper assertions were corrected for policy
`created_at` columns, outer versus quoted ICMP IP fields, replay timestamp
semantics, and the native constructor's path argument. These were validation
harness corrections; no application code change was required.

## Limits and final disposition

Application persistence is restricted to the explicit flow/classification
metadata schema. Synthetic payload-exclusion tests passed. All 2,950 rows at
the final snapshot matched the exact summary whitelist and
classification dataclass fields, had an observed client IP, and the database
contained no BLOB columns and passed integrity checking. Validation captures
and verbose reader output stayed outside Git. The full live PCAP, all six
LAN/WAN control PCAPs and verbose live reader output were deleted after
comparison; only necessary private metadata and sanitized counts remain.
No payload is added to SQLite,
application logs, JSON or the UI by the classifier.

No production-scale throughput claim, seven-day soak, exhaustive encrypted-app
accuracy claim, forced new physical DHCP address change, or executed full
rollback is implied. No classification-driven enforcement was added. This
acceptance work changes documentation only; implementation is still `00eb4e7`.

Final `/healthz`: healthy, 28,304 post-restart packets/normalizations, zero
normalization or classifier errors, zero capacity skips, 594 completed
classified/25 unclassified, 62 live native states, healthy storage and
synchronized enforcement. `NRestarts=0`, `LimitCORE=0`, DynamicUser and strict
filesystem sandbox confirmed; no warning-or-higher DCNMC journal entries in
the deployment interval. Final MemoryCurrent was 109,662,208 bytes. Tcpdump's
zero-drop sample and exact accounting comparison support **no material
regression observed**, not a claim that AF_PACKET exposes a service-wide drop
counter or that all workloads are lossless.

**Ready for v1.2 release finalization**, with the scoped limitations above.
All 20 requested acceptance targets have supporting evidence: native health
and exact version; additive migration, identity/history and policy retention;
live TCP/UDP/QUIC and separate DNS/unknown semantics; restart/history/IP
persistence; current-address controls/unblock/collision safety; NAT/routing;
metadata-only persistence; accounting and health; PCAP/reference comparison;
and viable preserved rollback. Address-transition and collision tests were
isolated privileged kernel tests; rollback was preflighted rather than executed.
No further physical-client action is needed for this acceptance record.

Evidence JSON and executed helpers are retained under the root-only backup,
including `deployment.json`, `restart-acceptance.json`, `packet-comparison.json`,
`live-accounting.json`, `physical-controls.json`, `final-acceptance.json`,
`packages-delta.json`, and `acceptance-scripts/`. The synthetic PCAP/reference
procedure is reproducible from tracked tools. The isolated control test can be
repeated on this gateway without changing the host namespace:

```sh
sudo unshare --net /opt/dcnmc/venv/bin/python \
  /var/backups/dcnmc-v1.2/20260908T174653Z/acceptance-scripts/dcnmc_isolated_controls.py
```

The archived deployment/backup helpers are records of the one-time cutover,
not idempotent upgrade commands. Follow [the upgrade procedure](ndpi.md) for a
future deployment; do not rerun them over a newer installation.
