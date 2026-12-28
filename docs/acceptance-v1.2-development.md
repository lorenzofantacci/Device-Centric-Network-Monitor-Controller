# v1.2 development validation — 2026-09-08

**Historical checkpoint:** implementation and local native validation were
complete on 2026-09-08. Subsequent explicit authorization enabled the completed
[Ubuntu gateway acceptance](acceptance-v1.2-gateway.md). The pending/approval
statements below describe this earlier checkpoint, not the current status.
Branch `v1.2-ndpi`, based on released v1.1.0 `c29c706`.

## Unit, fixture/PCAP replay and local integration

- 128 tests passed, including all existing 112 tests and four real-native tests.
  No tests skipped in the native-enabled run. Normal CI can omit the native
  dependency and explicitly skip those four tests.
- Ruff lint/format, compileall and `git diff --check` passed. The full diff
  against main and new native/history modules were inspected adversarially.
  Review fixed disabled-mode packet serialization overhead/failure exposure,
  worker shutdown resource races, and preservation of active DNS expiry.
- Reference PCAP unchanged: 12 packets, two logical devices, three active
  flows, zero normalization errors; existing event-time/accounting tests pass.
- Native test platform: macOS ARM64, Python 3.12, Scapy 2.7.0, Flask 3.1.3;
  real nDPI source tag 5.0, commit
  `375f99ef9fb4999d778b57bbeece171b3fa9fba6`. Library reports
  **`5.0.0-1-375f99e`**. Original shim compiled with Clang and
  `-Wall -Wextra -Werror`. Temporary GNU toolchain/source/install directories
  are outside Git; no Mac networking or system package changes occurred.
- The Mac validation adapter dynamically links the actual built shared library
  (verified with `otool -L`). For this local-only build its install-name was
  changed to the absolute temporary shared-library path. The supported Linux
  build script uses the library SONAME and sibling `$ORIGIN` lookup.
- Two identical native PCAP replays produced equal network snapshots. Native
  flow states were zero at EOF, no classifier failures occurred, and giveup
  guessing was disabled. A separate 1,000-flow packet-budget test freed every
  state and left short SYN flows unclassified. Capacity and malformed-input
  tests exercised explicit degradation without losing tracker accounting.
- Real native HTTP history survived SQLite close/reopen, preserved its DNS
  evidence and observed client IP, and contained neither HTTP request text nor
  User-Agent payload. Migration tests retained identity/address and logical
  device/destination policy state. Retention/upsert/storage-failure tests pass.

## Controlled reference comparison

Generated `tools/generate_classification_pcap.py` output has eight packets,
reserved addresses and synthetic content only. No physical captures committed.
`tcpdump -nn -r` independently confirmed endpoints, DNS A answer, TCP flags and
59-byte request / 40-byte response payload lengths. `ndpiReader -d -v 2`
reported the same three flow classifications (upstream reference, not ground
truth). The reader's optional risk/URL/text output is not imported into DCNMC.

| Flow | DCNMC nDPI app / confidence | DNS context | DCNMC IPv4 bytes ↑ / ↓ | Reader frame bytes ↑ / ↓ |
| --- | --- | --- | --- | --- |
| TCP client:50000 ↔ 198.51.100.10:80 | HTTP / DPI | example.test | 179 / 120 | 221 / 148 |
| UDP client:53000 ↔ gateway:53 | DNS / DPI | none for gateway endpoint | 58 / 86 | 72 / 100 |
| UDP client:50001 → 198.51.100.20:59999 | Unclassified / Unknown | none | 48 / 0 | 62 / 0 |

The 14-byte-per-packet difference is Ethernet framing, not an accounting
regression. Health reported seven packets inspected, two finalized classified
flows, one finalized unknown flow and zero native states; the eighth packet
needed no further native inspection after completion.

## Packaging and resource evidence

- Built 1.2.0.dev0 wheel and source archive. Wheel integrity, required templates,
  LGPL/GPL notices, and absence of `.so`/`.a`/`.dylib` payloads checked.
- Source archive includes original C shim, build tools, controlled fixture
  generator and reference PCAP. Separate target-directory wheel installation
  ran the real-native replay successfully, with repository source excluded
  from its Python import path.
- No new Python runtime dependency. Host build needs a C toolchain, autoconf,
  automake, libtool, pkg-config, git and libpcap development headers for the
  reader. The default library uses upstream bundled crypto; it does not add
  a runtime libgcrypt requirement. The gateway service does not need compilers.
- Native flow struct measured **1,208 bytes** on this build. The default 4,096
  state cap accounts for about 4.72 MiB of base structs, plus module caches and
  protocol-specific allocations. This is not a bound on total process memory.
  No gateway CPU/throughput/drop-rate benchmark has been performed. The local
  resource utility could not retrieve privileged macOS sysctl statistics;
  no RSS claim is made.
- Added pinned/cached Linux amd64 native CI job on Ubuntu 24.04. Workflow
  inspected but not dispatched (no push was performed). Target Ubuntu 26.04
  ARM64 native installation is still unvalidated.

## Privileged Linux gateway validation still required

Read-only inspection of the gateway VM confirmed Ubuntu 26.04 LTS aarch64,
active/healthy v1.1 service, no normalization errors at the inspected snapshot,
physical WAN default via 192.168.70.1 on the USB WAN interface (`enx-wan`),
LAN on the USB LAN interface (`enx-lan`), and management `enp2s0` without
Internet default. nDPI was absent;
Ubuntu's available package was 4.2-2.1build2. Table names `ip nat` and
`inet dcnmc` were observed. This does not validate the new backend.

Automatic approval review rejected full configuration export; inspection
continued with selected non-secret metadata. It separately rejected backups
and dependency installation, stating gateway mutation lacked explicit
permission despite the pasted milestone. Explicit confirmation was requested;
no gateway backups, dependencies, application deployment, restart or firewall
mutation were performed in this development checkpoint.

After approval, the agent must perform the documented
[build/upgrade/rollback procedure](ndpi.md), then run the native tests on Ubuntu,
verify installed library dependencies with `ldd`, apply the unit's `LimitCORE=0`
without broader sandbox changes, confirm health/version/live packet counters,
compare identity/address/policy before and after additive migration, and verify
completed classified history after restart. Existing
[physical identity/control acceptance](physical-deployment.md) remains the
regression procedure. Exact native test/reference/config commands are in
[nDPI acceptance](ndpi.md#acceptance-commands-and-limits).

Only then request a single batched human workload: use the test iPhone to open
YouTube and play one video, then open an ordinary HTTPS page. The agent should
perform all endpoint/classification/DNS/identity/history/health inspection and
technical control/restart checks itself. No classification claim about private
app traffic, QUIC, ECH or relays is established by these synthetic fixtures.
