# Architecture and semantics

## Supported packet path

The application observes the private Ethernet interface of an IPv4 gateway:

```text
client -> LAN capture -> route/FORWARD -> postrouting masquerade -> WAN
client <- LAN capture <- route/FORWARD <- conntrack reverse NAT <- WAN
```

LAN capture is essential. Outbound WAN packets have already been masqueraded
and no longer carry the client's private source address.

## Shared capture boundary

`LivePacketSource` and `PcapFileSource` both deliver Scapy packets to the same
normalizer. The live source uses one-second bounded capture polls so shutdown
does not wait indefinitely for another packet. Replay preserves file order and
can optionally preserve relative timing. Live expiry uses wall time; replay
expires prior flows against each packet's recorded timestamp so historical
PCAP results do not depend on when the file is replayed.

The normalizer emits only metadata from the selected outer IPv4 packet. TCP,
UDP, and DNS are recognized only when they are direct payload layers; transport
metadata nested inside IP-in-IP, GRE, or another encapsulation is not treated as
the outer flow. Admission traverses an Ethernet header and any directly nested
802.1Q/802.1ad VLAN headers, including stacked tags, before requiring IPv4 as
the actual outer network layer. It never traverses IPv6, GRE, IP-in-IP, or
another network-layer protocol merely because Scapy can find inner IPv4
recursively. A packet whose root layer is IPv4 is also supported.

It emits only:

- timestamp;
- Ethernet source/destination MAC when present;
- IPv4 source/destination;
- TCP/UDP ports where present;
- TCP flags, sequence number, and acknowledgment number;
- IPv4 total length;
- plaintext DNS A answers Scapy can decode.

No payload is retained after normalization.

## Attribution and direction

A client is a usable host IPv4 address inside `monitor.internal_network` that is
not listed in `monitor.gateway_ips`; the subnet's network and broadcast
addresses are excluded.

Configuration accepts only RFC 1918 subnets and requires at least one usable
non-gateway client address. Unknown configuration sections and keys are errors;
`check-config` reports whether nftables enforcement is effectively enabled.
Configured interface names are limited to 1–15 letters, digits, underscores,
dots, or hyphens; `.`, `..`, aliases containing `:`, path separators, and
whitespace are rejected.

- Client source, non-client destination: upload.
- Non-client source, client destination: download.
- Two client endpoints: ignored as ambiguous. Same-subnet traffic normally
  bypasses the router.
- No client endpoint: ignored.
- Client ↔ configured gateway traffic: attributed to the client even though it
  is locally terminated rather than forwarded.

The observed client-side Ethernet address becomes the device MAC. Enforcement
uses the static client IP, not the MAC.

## Byte accounting

Every directional byte total sums the IPv4 `Total Length` field (`ip.len` in
Wireshark/tshark). It includes the IPv4 header and transport payload, but excludes
Ethernet headers, padding, and FCS. Retransmitted packets count again because
they consumed observed network capacity.

Independent comparison must use the same capture interval, interface, filter,
and `ip.len` definition.

## Flow definition

The canonical key is already oriented around the attributed device:

```text
(protocol, device_ip, device_port, remote_ip, remote_port)
```

Reversing a packet therefore changes its direction counters but not its key.
Two devices contacting an identical remote IP/port from an identical source port
remain separate because `device_ip` is part of the key.

### TCP

The tracker observes, but does not fully validate, the TCP state machine:

- SYN from one side: `establishing`;
- SYN observed from both directions: `established`;
- one FIN: `closing`;
- FIN from both directions: completed as `closed`;
- any RST: completed as `reset`;
- no relevant flags: `observed`, useful for capture that begins mid-connection.

The first bare SYN sequence number is retained for each direction. Repeating
that same SYN remains in the generation even after a SYN-ACK was observed, and
retransmitted SYN-ACKs also remain there. A different bare-SYN sequence from the
same endpoint is incompatible with an active generation and replaces it. A
first opposite-direction bare SYN is accepted only while a simultaneous open
is still plausible. Any bare SYN after completion starts a new generation.
Idle TCP flows expire after `tcp_idle_timeout_seconds`; a one-sided FIN uses the
shorter closing timeout. A final ACK or other late packet arriving shortly
after both FINs (or an RST) is counted into that completed flow rather than
creating a false new flow.

These states describe flags seen by this capture, not authoritative kernel
conntrack state. Sequence validation and stream reassembly are out of scope.

### UDP

UDP packets with the same device-oriented key are one flow until no packet is
seen for `udp_idle_timeout_seconds`. There is no connection establishment or
closure state.

### Fragments and bounded state

IPv4 fragments are not reassembled. A fragment without transport ports updates
device counters as `OTHER` but cannot join a TCP/UDP flow. Recently completed or
expired flows are bounded by `recent_flow_limit`; active flows remain until
completion or timeout. Restart clears all observations.

Replay event time is monotonic in packet-delivery order. Every admitted IPv4
packet with a timestamp equal to or newer than the replay clock advances or
retains that clock, including packets later ignored for attribution. A replay
packet older than the clock is counted as ignored and makes no device, flow,
rate, destination, or DNS-state change. This prevents a late replay packet from
resurrecting an expired flow or replacing newer DNS context.

Live capture does not discard a valid packet solely because its observed
timestamp regressed. It processes the packet at the current logical timestamp,
so lifetime counters and flow packets include the traffic while rate buckets,
flow ages, destination times, and expiry remain nondecreasing. Opportunistic
DNS answers from that regressed packet are not learned, because they cannot
safely replace context observed at a newer source timestamp. Timestamp zero is
a valid event time rather than a missing-value sentinel in either mode.

Rate memory is bounded by one bucket per device per observed second within the
configured window. This makes the reported rolling rate a one-second-granularity
estimate: the boundary can retain up to one extra second. Distinct destination
history is bounded by `destination_limit` per device and evicts the least
recently observed address when full. Lifetime directional counters remain exact
for every normalized packet processed since startup.

## DNS context

Observed plaintext DNS A answers received by a device are cached per device and
destination address for `dns_context_seconds`. Client-originated DNS responses,
including outbound mDNS announcements, are not learned. A displayed name means
only that the device recently received that address in a DNS response. Shared
addresses, cached answers,
encrypted DNS, changing records, and unrelated connections make stronger
attribution invalid.

## Web and concurrency

Capture and expiry run in background threads. Tracker operations use one
re-entrant lock to provide coherent snapshots. The Werkzeug server is threaded
and bound to an IPv4 loopback address enforced by configuration validation.
Policy forms use a process-random CSRF token. There is intentionally no remote
authentication layer; remote access uses an SSH tunnel.

## Restriction model

SQLite stores desired policy only:

- blocked client IPv4 addresses;
- blocked `(client IPv4, exact forwarded destination IPv4)` pairs outside the
  configured internal subnet.

The v1 controller acts only in the nftables `forward` hook. Gateway addresses
and other addresses inside the configured LAN are rejected as destination
policies because gateway-local or same-L2 traffic does not reliably traverse
that hook. Accepting such a row would misrepresent it as enforceable.

On startup and each mutation, the controller:

1. lists nftables tables as JSON;
2. refuses an existing `inet dcnmc` table unless it carries the exact
   `managed-by-dcnmc-v1` ownership comment and a valid kernel handle;
3. validates every value again, including persisted values;
4. renders a transaction that deletes only the verified table handle and
   uses explicit `create table` semantics to acquire `inet dcnmc` with the
   ownership comment before adding any sets, chain, or rules;
5. runs `nft --check --file -`;
6. applies the same text with `nft --file -`.

No shell is used. A same-named table without the marker is treated as an
unrelated collision and is left unchanged. Handle-based deletion also makes a
same-name replacement between inspection and application fail rather than
delete the replacement. If no table existed during inspection but another
process creates one before application, explicit creation fails and nft rolls
back the whole batch before adding application objects. If the owned table
exists, deletion and recreation occur in that same atomic transaction. The
chain hooks `forward` at priority `-10` and drops:

- LAN-source packets from blocked devices;
- LAN-destination packets to blocked devices;
- both directions of LAN device/destination pairs in the pair set.

Its policy is `accept`; baseline routing/NAT remains separately owned by the
gateway configuration.

SQLite is desired state. The manager separately records the last policy that
the current process confirmed as applied. A failed apply leaves desired state
intact for a later reconciliation, preserves the last-confirmed applied state,
marks enforcement unsynchronized, and exposes the reconciliation error in the
UI and health response for the lifetime of the process. `OSError` and command
timeout failures follow the same path as an nft nonzero exit. A successful later
reconciliation clears the error. This is not continuous drift detection: an
administrator changing the table after a successful reconciliation can make
the in-process last-confirmed view stale until the next reconciliation or
process restart.

When enforcement is disabled, the application does not invoke nft, inspect an
existing table, or claim that kernel enforcement is absent. The UI states that
kernel policy is unknown and that any prior `inet dcnmc` table must be inspected
or removed explicitly.
