# v1.2 nDPI classification and recent history

Version 1.2.0 adds optional protocol/application evidence and bounded completed
flow summaries. It does not change device identity or exact-IP policy semantics.
Verified Ubuntu ARM64 deployment, migration/restart, physical traffic and
control results are recorded in [gateway acceptance](acceptance-v1.2-gateway.md).
The earlier [development checkpoint](acceptance-v1.2-development.md) records
local tests and packaging validation.
The release baseline is v1.1.0. The finalization branch is ready for a manual
merge and v1.2.0 tag, but this document does not claim that either has occurred.

## Dependency decision

Target: nDPI **5.0**, tag commit
`375f99ef9fb4999d778b57bbeece171b3fa9fba6`. Ubuntu 26.04 ARM64's available
`libndpi-dev` is 4.2-2.1build2, too old for the selected explicit classification
state API. Upstream 6.0 changes licensing; this milestone deliberately pins the
preceding LGPL-3.0-or-later release. This is a compatibility/support pin, not a
claim that 5.0 is the newest release or free of bugs.

A small original C shim compiles against the pinned public headers and exports
opaque handles plus primitive result fields. Python's standard-library ctypes
calls this shim, not nDPI structs. Compile-time major/minor checks and runtime
API/flow-size checks reject mismatches. The shim uses public API calls and
public header fields for confidence. Any future dependency upgrade requires
rebuilding and retesting the adapter.

The upstream Python binding preprocesses broad struct definitions and has
finalizer-based cleanup that does not call `ndpi_free_flow` to free nested flow
data; it also does not expose all the new state semantics needed here. Direct
ctypes struct mapping would couple Python to layout/ABI. CFFI or a Python C
extension could work but add packaging machinery; a narrow shared shim keeps
ordinary Python installs and tests native-independent. Runtime subprocesses,
reader-output parsing and cloud classification are not used.

See [third-party notices](../THIRD_PARTY_NOTICES.md). libnDPI is dynamically
linked and external to the Python wheel. Original project code remains MIT.

## Flow and privacy semantics

The existing tracker alone chooses canonical bidirectional flows, TCP
retransmissions/generations, close/reset/replacement and UDP/TCP expiry. The
tracker lock serializes native packet/finalization calls against web reads and
expiry. A process-wide lock additionally serializes module initialization.

The capture callback passes supported outer IPv4 bytes in a separate ephemeral
argument; `NormalizedPacket` remains metadata-only. No raw bytes are assigned
to DCNMC flow state, logs, JSON, templates or SQLite. The shim rejects incomplete,
fragmented, malformed or unsupported datagrams before inspection. Unsupported
classifier input still contributes to the existing accounting semantics.
nDPI performs its own bounded in-memory inspection and may maintain protocol
parser state; DCNMC does not export that state, certificates, URLs, fingerprints,
credentials, risk strings or payload. No packet-content archive is introduced.

Each canonical generation gets native state on its first classification input.
Results can evolve from inspecting/partial to monitoring/classified, using
upstream names rather than invented probability scores. `monitoring` and
`classified` represent a final upstream classification; DCNMC frees the native
state because it needs no additional metadata. Otherwise close, reset,
replacement, expiry, shutdown or a configured packet budget calls giveup and
frees nested data plus the native flow. Giveup port/IP guessing is disabled.
An early stop is recorded separately from upstream state: `finalized` means
inspection ended, not that an unknown flow became known. Short/unknown flows
remain valid. Native state is capped independently of authoritative flows;
capacity exhaustion marks that flow unclassified and health degraded.

Replay timestamps come from the existing monotonic event clock, converted to
milliseconds. Backward replay events remain ignored. At EOF, native inspection
is finalized/freed while the last-packet active-flow snapshot remains intact,
matching the established replay behavior: EOF is not an observed TCP close.
Replay uses in-memory identity and never writes the configured live database.
Service shutdown stores open flows with reason `shutdown`; a crash can lose
active flow counters, but committed completed summaries survive.

## Evidence and UI

Observed client/remote IPv4 endpoints, ports, transport, IP-byte/packet totals
and timestamps remain facts from capture. Each flow preserves its observed
client IP even after DHCP identity changes.

DNS context is the latest locally observed IPv4 answer for that logical device
and destination within `monitor.dns_context_seconds` when a flow packet arrives.
Active snapshots retain the existing expiring DNS view. On completion, the
flow retains the last packet-correlated name and observation timestamp as a
historical snapshot. This is not DNS-TTL validation, a complete alias set, proof of a web
visit or proof of content consumption. Later answers do not rewrite completed
summaries. nDPI master/application/category/confidence/IDs/state/version are
separate evidence, never overwritten by a DNS name.

The device page groups current active flows by nDPI engine/version/master/app,
showing disjoint counts and total IP bytes since those active flows began.
These are not all-time totals or recent-history totals. Completed history is a
separate latest-100 table with original endpoints, DNS and native evidence.
Persistent row links cannot be confused with per-process live flow IDs.

TLS/HTTPS and QUIC may be recognized without exposing content. ECH, DoH/DoT,
VPNs/tunnels, Apple Private Relay, shared CDNs, missing DNS and reused addresses
limit attribution. Protocol names are not exact browser history, URLs, human
intent, content titles or security verdicts. Classification never changes
nftables policy; domain/application/category blocking remains excluded.

## Configuration and failure reporting

```toml
[classification]
enabled = false
library_path = "/opt/dcnmc/ndpi/lib/libdcnmc_ndpi.so"
max_flows = 4096
max_packets = 64

[history]
enabled = true
retention_days = 7
max_rows = 10000
```

Defaults preserve monitoring on hosts without nDPI. Strict TOML rejects unknown
keys, nonboolean enable values, relative library paths, nonpositive limits and
excessive values (native states 65,536; packet budget 255; retention 365 days;
history 1,000,000 rows). The native upstream per-flow packet limit can finish
inspection before the outer DCNMC budget.

When enabled, a missing library/API mismatch/init failure leaves accounting and
controls running but `/healthz` returns 503 with an unavailable backend. Per-flow
input/allocation/boundary errors or capacity skips also make health degraded
for the process lifetime, with cumulative counters; restart clears diagnostics.
Disabled classification is explicitly healthy/disabled. Health includes version,
packets presented, finalized classified/unclassified counts, failures, active
native states and the compiled native flow size. Python exceptions are redacted
to type names. A native segfault cannot be caught by Python: the existing systemd
restart policy is the recovery boundary, not a claim of native crash isolation.

## Persistence

`flow_history` is additive and idempotent; it does not change v1.1 identity or
policy tables. Indexed columns are `(device_id,last_seen,history_id)` and
`last_seen`; JSON summaries contain an explicit metadata whitelist including a
structured classification object. `(session_id,flow_id)` is unique, allowing
late TCP teardown packets to update a completed summary without duplicate rows.
The logical device ID joins existing identity; the observed client IP is stored
independently. There is no packet table or native-state serialization.

Every completion/upsert transaction prunes age and global row limits. Live
expiry also prunes (including quiet periods), and startup prunes against wall
clock. Deterministic fixtures use event time. SQLite reuses freed pages; pruning
bounds retained rows, not an instantaneous filesystem shrink. No automatic
VACUUM stalls capture. History uses its own locked SQLite connection; failures
set unhealthy diagnostics without an unbounded retry queue. Live counters,
active flows, rates and native states remain in memory. Avoid running multiple
live instances against the same gateway/database.

## Build and Ubuntu dependency boundary

On Ubuntu 26.04 ARM64 (also suitable for Linux amd64 CI), as a build user:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends build-essential autoconf automake libtool pkg-config libpcap-dev git python3-venv
sh tools/build_ndpi.sh /tmp/dcnmc-ndpi-source /tmp/dcnmc-ndpi-install
python3 tools/build_ndpi_shim.py --prefix /tmp/dcnmc-ndpi-install
DCNMC_NDPI_SHIM=/tmp/dcnmc-ndpi-install/lib/libdcnmc_ndpi.so PYTHONPATH=src python3 -m unittest tests.test_ndpi_native -v
```

Use a Python venv with `pip install '.[dev]'` for those tests. No Scapy dependency
was added: it was already the runtime decoder. Build tools are unnecessary in
the running service. Keep the source pin and notices for rebuild/replacement.

The accepted Ubuntu installation added 48 packages. The six requested native
build inputs were `build-essential`, `autoconf`, `automake`, `libtool`,
`pkg-config`, and `libpcap-dev`; the other 42 additions were their compiler,
development-header and build-tool dependencies. `git`, `python3-venv`, and
`tshark` were requested but already installed. `libbz2-1.0` received an ordinary
Ubuntu security update and is not an nDPI runtime dependency. Exact package
names and versions are recorded once in the
[v1.2.0 release record](acceptance-v1.2.0.md#ubuntu-package-audit).

Read-only `ldd` inspection on the accepted gateway found that
`libdcnmc_ndpi.so` and `libndpi.so.5` need only the installed external library,
glibc, and libm. None of the 48 additions is required by the running service.
The optional `ndpiReader` reference executable additionally needs the system
libpcap and its existing system dependencies; development headers are not
needed after linking.

For a lean host, prefer building in a disposable Ubuntu 26.04 builder and copy
the complete `/opt/dcnmc/ndpi` prefix, including notices and pinned source/build
records, to the gateway. If cleanup must occur in place, never copy an apt
removal list from another host. First simulate it and inspect every proposed
removal:

```sh
sudo apt-get -s autoremove --purge \
  build-essential autoconf automake libtool pkg-config libpcap-dev
```

Only after the host-specific list is accepted may the same command be run
without `-s`. Then verify `ldd` has no unresolved entries for both shared
libraries and `ndpiReader`, run the native test, validate configuration, restart
the service, and require healthy status:

```sh
ldd /opt/dcnmc/ndpi/lib/libdcnmc_ndpi.so
ldd /opt/dcnmc/ndpi/lib/libndpi.so.5
ldd /opt/dcnmc/ndpi/bin/ndpiReader
cd /opt/dcnmc/source
DCNMC_NDPI_SHIM=/opt/dcnmc/ndpi/lib/libdcnmc_ndpi.so \
  PYTHONPATH=src /opt/dcnmc/venv/bin/python -m unittest \
  tests.test_ndpi_native -v
/opt/dcnmc/venv/bin/dcnmc check-config --config /etc/dcnmc/config.toml
sudo systemctl restart dcnmc
systemctl is-active dcnmc
curl --fail http://127.0.0.1:8080/healthz
```

The release finalization did not perform this cleanup because preserving the
accepted gateway was more important than cosmetic package minimization.

## Fresh v1.2.0 install

Start from the v1.2.0 source/tag and its separately supplied wheel plus SHA-256
sidecar. Verify the wheel, build the pinned native prefix as an ordinary build
user, and test it before installing either artifact:

```sh
sha256sum --check device_centric_network_monitor-1.2.0-py3-none-any.whl.sha256
sh tools/build_ndpi.sh /tmp/dcnmc-ndpi-source /tmp/dcnmc-ndpi-install
python3 tools/build_ndpi_shim.py --prefix /tmp/dcnmc-ndpi-install
DCNMC_NDPI_SHIM=/tmp/dcnmc-ndpi-install/lib/libdcnmc_ndpi.so \
  PYTHONPATH=src python3 -m unittest tests.test_ndpi_native -v
sudo install -d -m 0755 /opt/dcnmc/ndpi
sudo cp -a /tmp/dcnmc-ndpi-install/. /opt/dcnmc/ndpi/
sudo chmod -R a+rX /opt/dcnmc/ndpi
sudo python3 -m venv /opt/dcnmc/venv
sudo /opt/dcnmc/venv/bin/python -m pip install \
  ./device_centric_network_monitor-1.2.0-py3-none-any.whl
```

Continue with the reviewed config and service installation in
[Ubuntu gateway installation](installation.md#5-install-the-application). Set
`classification.library_path` to the installed shim, validate the exact config,
and only then enable/start the service. Do not replace an existing native prefix
or application directory with these fresh-install commands.

## v1.1 to v1.2.0 upgrade

Before upgrade, verify service health, physical WAN route and nftables ownership.
Make a SQLite online backup of `/var/lib/dcnmc/state.db`; copy the config and
preserve the installed source/venv under a root-only backup directory. Never
copy a live SQLite file without the backup API or a stopped writer. Stage a new
wheel/source and native prefix before stopping the working service.

Install the native prefix under `/opt/dcnmc/ndpi`, readable/executable by the
existing DynamicUser. The shim's `$ORIGIN` rpath finds its sibling libnDPI;
libnDPI's system dependencies must be installed. Install the Python wheel in
`/opt/dcnmc/venv`. Preserve the user's config and append only the new sections,
then enable classification. Do not replace interface, gateway, DHCP or policy
settings with example values. The existing systemd sandbox supports reading
shared libraries here and is not weakened. `LimitCORE=0` disables process core
dumps containing ephemeral packet bytes; apply the updated unit and daemon-reload.

Restart `dcnmc`, inspect `/healthz` and journal, compare identity/address/policy
rows, and verify flow history after traffic and a second restart. Rollback:
stop the service, restore the preserved venv/source and config, restore the DB
backup if required, then restart. Leave unrelated routing/firewall/AP settings
alone. Restoring a DB backup discards observations collected since that backup.

## Acceptance commands and limits

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
ruff check src tests tools
ruff format --check src tests tools
python3 -m compileall -q src tests tools
python3 tools/generate_classification_pcap.py /tmp/dcnmc-controlled.pcap
DCNMC_NDPI_SHIM=/opt/dcnmc/ndpi/lib/libdcnmc_ndpi.so PYTHONPATH=src python3 -m unittest tests.test_ndpi_native -v
/opt/dcnmc/ndpi/bin/ndpiReader -i /tmp/dcnmc-controlled.pcap -d -v 2
curl -fsS http://127.0.0.1:8080/healthz
systemctl is-active dcnmc
ip -4 route show default
sudo journalctl -u dcnmc --since '-5 minutes' --no-pager
```

The controlled fixture should identify HTTP and DNS, preserve independent
`example.test` DNS context, leave the high-port UDP exchange unknown, and free
all native states at EOF. `ndpiReader` is an upstream-reference implementation,
not independent ground truth. Do not commit private physical PCAPs. Physical
traffic still needs endpoint evidence and plausible, explicitly limited names;
no fixture result proves privileged live capture. Resource counts and native
struct size are diagnostics, not throughput benchmarks. One shared module plus
bounded states limits native allocation count; protocol-specific auxiliary
allocations add to the struct-size estimate. History writes happen on completion
and can add capture latency; no production-scale performance claim is made.
