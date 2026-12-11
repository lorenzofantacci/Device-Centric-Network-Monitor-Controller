# Live monitoring and retained traffic

The overview and device pages poll the local Flask API every two seconds.
Rates count observed IP bytes per second over the tracker rate window. The
browser keeps at most 10 minutes of rate samples. Traffic history uses per-device,
per-protocol minute deltas, buffered in memory and flushed approximately every
five seconds. The selected historical window groups retained minutes into bars;
weekly bars align to Monday UTC. Empty intervals have no measurement.

By default the analytics store retains up to 30 days and 100,000 minute rows.
The row cap can shorten effective retention on busy networks. Set
`[analytics].enabled`, `retention_days`, and `max_rows` to control storage.
Completed connections and their application labels use the existing
`[history]` limits. Application totals in connection search cover the
displayed results. The timeline uses device and address observation times.
Active/recent mean traffic has been observed within 30/300 seconds.

Device names and group labels are operator metadata. A locally administered
MAC is labelled private/local. The dashboard does not infer manufacturers.
Existing logical IDs, address observations and completed flows are retained.

Security observations use fixed one-minute windows, capped in-memory state and
retained evidence. They include TCP SYN destination/port patterns, new-flow
frequency, destination fan-out and unusually long labels in observed DNS
answers. Configure `scan_threshold`, `connection_threshold`,
`fanout_threshold`, or `security_enabled = false` in `[analytics]`.
An optional absolute `indicator_file` is an operator-maintained UTF-8 file
with one exact IPv4 address, a tab and a source label per line. Keep its
provenance and licence with the file. DCNMC fetches no feed, sends no telemetry
to a feed provider and activates no policy in response to an event.

## Access and operation

The management socket remains IPv4 loopback. Use an existing SSH tunnel. To
require an operator login, run `dcnmc hash-password` and save only its output
to an operator-provisioned file readable by the service. Set the absolute path
as `[web].password_hash_file`. The process signs sessions with a fresh key,
limits them to 30 minutes and rotates the CSRF token at sign-in. For an existing
installation without that setting, loopback and SSH access remain the boundary.

The Policies page reads the owned nftables table. Drop counters reset on
replacement. Gateway-local and bypass traffic are outside policy coverage.

Use **Policy editor** to create device groups and save bandwidth caps, blocks,
quarantine or exact destination restrictions. Assign group membership on each
device's details page. Managed restrictions and managed bandwidth start
disabled and can be enabled independently. Schedules use one-time UTC start
and end times. For bandwidth rules, a blank direction inherits any lower
priority rule and zero clears the cap. Equal-priority device rules take
precedence over group rules, then newer rule IDs win. Active denies combine,
and a whole-device deny supersedes shaping. Quarantine blocks forwarding;
access to gateway-local services and other devices on the LAN can continue.

The editor distinguishes saved rules and current decisions from verified
kernel state and counters. **Preserve existing root queue** uses separate
upload and download IFBs and requires unused LAN ingress and egress hooks.
It refuses to replace unrelated traffic control. Managed rules reconcile
after service restart and capture interface recovery. A domain name may be
recorded as evidence for an expiring exact-address restriction. The address
can serve several domains or change, and encrypted DNS, VPNs and delayed
classification limit what can be inferred. Application classifications are
observations.

Device details show the locally installed systemd OUI database's vendor when
available and the observed evidence supporting an inference. Private MACs
stay distinct. **Associate records** stores a reversible link and an operator
note while preserving separate device IDs, traffic history and policy targets.

System health reports packets offered to the capture socket and socket drops
over the same interval. The kernel filter admits IPv4 and tagged Ethernet.
With IPv6 observation enabled it also admits IPv6. Tagged inner protocols are
filtered in Python. Offload can group multiple wire packets into one captured
frame. Kernel socket statistics exclude earlier interface drops and cannot
recover lost bytes. The live Linux reader drains raw Ethernet frames in bounded
batches. It decodes ordinary TCP/UDP headers directly and uses Scapy for DNS,
IPv6 extension headers and other frames that need full dissection. Replay keeps
the Scapy decoder. The reader requests a 32 MiB effective receive buffer on
Linux when privileges allow. System health shows the actual buffer size.

Live measurements show their timestamp and age. The dashboard marks stale
graphs and unavailable rates when polling or capture fails. **System health**
retains up to 64 sampled loss intervals in SQLite and displays recent entries
after recovery or restart. Counters for a newly opened socket start at zero.

Repeat observations of a current MAC and address are persisted at the next
successful expiry poll or before a conflicting observation. Completed live
flow summaries wait in a bounded 4,096-entry queue and are committed in batches
outside the tracker lock. A busy write leaves the batch pending for retry. The
history counters show pending summaries and queue overflow separately from
packet socket drops.
The capture worker reopens a lost interface with bounded retry delays. The
dashboard retains access to existing observations while capture is unavailable.
Capture is degraded during recent socket loss or when statistics are missing.

To observe routed IPv6, set `[monitor].ipv6_network` and
`[monitor].ipv6_gateway_ips` to the LAN prefix and gateway IPv6 addresses.
DCNMC associates observed unicast addresses with their Ethernet MAC, retains
up to 16 addresses per device, and counts IPv6 separately in snapshots and
traffic history. IPv6 nDPI classification and fragment reassembly are pending.

Optional `[nftables].ipv6_mac_block = true` covers outbound forwarded traffic
from the known LAN MAC. Reserving one packet mark bit with
`ipv6_forward_mark` enables the LAN egress hook for inbound traffic and exact
IPv6 destination pairs. Reserve the bit across nftables, routing and traffic
control before opting in. The egress hook checks the neighbor-resolved Ethernet
destination, so IPv6 address rotation on the same MAC needs no rule update.
The managed rules preserve gateway-local traffic. MAC changes and paths that
bypass the LAN hook are outside coverage. Keep IPv6 enforcement disabled on a
gateway until its actual forwarding topology has been verified.

For a dedicated Linux lab LAN with an unused root queue, `dcnmc shaping apply
--plan PATH` installs explicit per-MAC IPv4 and IPv6 upload and download
limits. The TOML plan supplies `lan`, a new `ifb` interface name,
`ceiling_mbps` and `[[device]]` entries with `mac`, `upload_mbps` and
`download_mbps`. Use `shaping status` to read verified class counters and
`shaping remove` with the same plan for cleanup. The policy file persists
the desired limits. Reapply explicitly after a host reboot. The shaper refuses
an existing unrelated root queue or ingress configuration.

Activity baselines use bounded in-memory samples of active minutes. Periodic
connection events require repeated short completed TCP flows to the same
destination. Routine service ports and irregular intervals suppress alerts.
The retained events carry supporting evidence and never apply a policy.

Create a consistent, private backup without stopping capture:

```sh
dcnmc backup --config /etc/dcnmc/config.toml --output /path/to/new-backup.db
```

The command refuses an existing output and checks the copy with SQLite.
For restoration, stop the service, preserve the current database and sidecars
under separate names, verify the chosen backup with SQLite, then restore it
with the original file ownership and mode. Review desired policies before
restarting as persisted restrictions reconcile on startup.
