# Privileged Ubuntu acceptance — 2026-09-03

## Verdict

**PASS.** Commit `6b5185d088a0c1d5bbecd2dda794c38238e1937c` passed the
privileged Linux gateway acceptance on the snapshotted three-VM ARM lab. It is
reasonable to proceed to final review and merge/tag preparation. This run did
not merge, tag, push, or modify `main`.

## Validated environment

| Item | Observed value |
|---|---|
| Gateway OS | Ubuntu 26.04 LTS ARM64 |
| Gateway kernel | `7.0.0-29-generic` |
| Python | `3.14.4` |
| nftables | `1.1.6` |
| tcpdump | `4.99.6` |
| tshark | `4.6.4` |
| systemd | `259` |
| WAN | `enp2s0`, `172.16.211.129/24`, default via `172.16.211.2` |
| LAN | `enp26s0`, `10.0.10.1/24` |
| Client A | `10.0.10.11/24`, default only via `10.0.10.1` |
| Client B | `10.0.10.12/24`, default only via `10.0.10.1` |
| Repository archive SHA-256 | `3053dead99d32eda744164abf5f65eb13c72e74da1648158f71d9fd9a7169638` |

IPv4 forwarding was `1`. The pre-existing persistent firewall was one unrelated
`table ip nat` with an `enp2s0` masquerade rule for `10.0.10.0/24`. It remained
present with the same rule before, during, and after application tests and all
reboots. The example `dcnmc_gateway_filter`/`dcnmc_gateway_nat` baseline tables
were intentionally not added: `deploy/gateway.nft` is documented for a fresh
lab ruleset, while this lab already had reviewed persistent NAT. Adding a
second NAT baseline would not have been a clean preservation test.

## Exact capture and accounting evidence

Both clients generated three TCP/80 requests and three UDP/53 queries to
`1.1.1.1` in the same one-second interval. Every request/query succeeded.
Independent simultaneous gateway captures reported zero kernel drops.

| Capture | Packets | SHA-256 |
|---|---:|---|
| LAN `/tmp/dcnmc-lan.pcap` | 194 | `829c8047808aad14b3a6b4a4bd9d084243d8ea61e8b0f7d3021ad7edf383275a` |
| WAN `/tmp/dcnmc-wan.pcap` (filtered to `1.1.1.1`) | 78 | `a872c40d416663c46ae89c895a11a60d6fe6cde6f132885a55eec920d3bc86bc` |

`capinfos` reported strict timestamp order and the replay reported 194 seen,
194 normalized, zero normalization errors, and zero ignored packets.

| Device/direction | tshark packets | tshark `ip.len` bytes | Replay packets | Replay bytes |
|---|---:|---:|---:|---:|
| Client A upload | 52 | 7,826 | 52 | 7,826 |
| Client A download | 48 | 7,987 | 48 | 7,987 |
| Client B upload | 49 | 7,667 | 49 | 7,667 |
| Client B download | 45 | 7,732 | 45 | 7,732 |

The application and tshark totals matched exactly. tshark conversations and
application flow output also agreed on six closed TCP flows and six UDP flows
to `1.1.1.1`, separated by client and ephemeral source port.

LAN captures showed the two private client addresses. For the controlled
traffic, the WAN capture showed only `172.16.211.129` and `1.1.1.1`: 36 TCP and
6 UDP frames outbound, 30 TCP and 6 UDP frames inbound. It contained zero
packets carrying either private client address. This is observation of
pre-/post-NAT packet headers; the NAT mapping conclusion is derived from the
matched endpoints, timing, protocol, and counts.

Ubuntu 26.04's tshark AppArmor profile denied the original tcpdump-owned files
under `/tmp`. User-owned byte-identical copies had the same hashes and were
readable. `docs/validation.md` now makes the known capture files operator-owned
before tshark analysis.

## Enforcement, persistence, and failure evidence

- Whole-device block: Client A TCP timed out (`curl` 28), UDP timed out (`dig`
  9), and ICMP lost 100%; Client B simultaneously succeeded for TCP, UDP, and
  ICMP. The outbound device-drop counter reached 7 packets/488 bytes. The LAN
  PCAP contained six Client A attempts to `1.1.1.1` and no replies. Removing the
  block restored Client A TCP and UDP.
- Exact destination block: `10.0.10.11 . 1.1.1.1` appeared in the nft set.
  Client A TCP/UDP to `1.1.1.1` timed out while Client A TCP/UDP to `1.0.0.1`
  and Client B TCP/UDP to `1.1.1.1` succeeded. The pair-drop counter reached 5
  packets/320 bytes, matching five captured Client A attempts and no replies.
  Removing the pair restored Client A.
- Restart reconciliation: SQLite held device block `10.0.10.11` and pair block
  `10.0.10.12 . 1.1.1.1`. A service restart changed PID `11616` to `13434`,
  recreated the owned table at a new positive handle, retained both exact
  desired sets, returned healthy/synchronized status, and behaviorally enforced
  both restrictions. UI cleanup emptied SQLite and both kernel sets.
- Desired/applied failure distinction: replacing the known application table
  with a disposable unowned sentinel made a UI-requested pair block persist in
  SQLite but fail reconciliation. Health returned 503 with
  `enforcement_synchronized=false`, the UI said `not confirmed applied`, the
  sentinel table hash stayed unchanged, and Client A still reached the desired
  blocked destination. After deleting only the known sentinel and restarting,
  the desired pair was reconciled and traffic was blocked. UI cleanup restored
  access.
- Ownership collision: with the service stopped, a disposable unmarked table
  containing `administrator-collision-sentinel` had SHA-256
  `84bd10fa810f4dae42158599b870e2d0e4df13287a420ce1b00c1db9048f984e`
  both before and after the service failed. The diff was empty and the journal
  reported refusal to replace the unmarked table. Deleting that reviewed
  sentinel and starting the service restored a healthy marked table.

## systemd, capture, UI, and reboot evidence

- The service ran as dynamic non-root UID/GID `64131` before reboot, with only
  effective/bounding capability mask `0x3000` (`CAP_NET_ADMIN` and
  `CAP_NET_RAW`) and `NoNewPrivs: 1`.
- `/proc/<pid>/fd/5` was packet socket inode `23774`; `/proc/<pid>/net/packet`
  showed that inode as an `ETH_P_ALL` socket on interface index 3
  (`enp26s0`). Live health counters increased and attributed the two expected
  client IP/MAC pairs separately.
- The application's only listener was `127.0.0.1:8080`. Both clients received
  connection refusal at `10.0.10.1:8080`. Loopback health and server-rendered
  pages showed both clients and actual synchronized/error policy states.
- All three VMs were rebooted. Gateway boot ID was
  `89d51cb9-5c48-4b66-aed6-3e4059ec946c`; Client A boot ID was
  `8ef5b315-62da-4952-a824-8f8c61bbd794`; Client B boot ID was
  `55020eac-ed0e-4793-9228-6d34e9fb0bf8`. After boot, nftables and dcnmc were
  enabled/active, forwarding and NAT were present, dcnmc recreated its marked
  table, health was 200, both clients retained one default route, and both
  passed gateway ping, Internet ping, TCP, and UDP checks.

## Acceptance matrix

| # | Acceptance item | Result | Evidence |
|---:|---|:---:|---|
| 1 | Interface/routing/sysctl topology | PASS | Addresses/routes matched the declared topology; forwarding=1 |
| 2 | Simultaneous client routing/NAT | PASS | Concurrent TCP/UDP success from both clients; paired LAN/WAN captures |
| 3 | Clean repository/package install | PASS | No prior `/opt/dcnmc`, `/etc/dcnmc`, or unit; verified archive installed successfully |
| 4 | Dependencies and permissions | PASS | Declared packages installed; non-root dynamic UID and exact capabilities observed |
| 5 | systemd deployment/restart | PASS | Enabled/active, PID changed on restart, healthy reconciliation |
| 6 | Live AF_PACKET capture | PASS | Packet socket inode/interface plus increasing live counters |
| 7 | Separate A/B attribution | PASS | Distinct IP/MAC devices and per-device counters/flows |
| 8 | Controlled bidirectional TCP/UDP flows | PASS | Six TCP plus six UDP conversations agreed with tshark |
| 9 | Exact packet/IP-byte accounting | PASS | All four directional totals matched exactly |
| 10 | Actual NAT behavior | PASS | Private addresses on LAN; WAN address only post-NAT; zero private addresses on WAN |
| 11 | Whole-device block isolation | PASS | A failed TCP/UDP/ICMP; B passed; nft counters and PCAP agree |
| 12 | Device unblock recovery | PASS | A TCP/UDP restored after UI removal |
| 13 | Destination-specific isolation | PASS | Only A→1.1.1.1 failed; A→1.0.0.1 and B→1.1.1.1 passed |
| 14 | Desired vs applied success/failure | PASS | 200 synchronized success and 503 explicit unconfirmed failure states verified |
| 15 | Ownership/collision safety | PASS | Unmarked sentinel preserved byte-for-byte; service refused startup |
| 16 | Restart persistence/reconciliation | PASS | Exact SQLite policy reconstructed in nftables and behaviorally enforced |
| 17 | Full reboot/service recovery | PASS | Unique post-reboot boot IDs for all three VMs and complete recovery checks |
| 18 | Unrelated firewall preservation | PASS | Pre-existing `table ip nat` and masquerade rule survived all operations/reboots |
| 19 | UI/health/status accuracy | PASS | Loopback-only UI, real devices, synchronized and failed states matched kernel behavior |
| 20 | Independent usability after cleanup | PASS | Empty desired/kernel sets; both clients passed TCP/UDP/ping after reboot |

## Final state and findings

No BLOCKER, IMPORTANT, or MINOR product findings remain from this run. The
AppArmor/tshark validation-procedure defect was fixed and regression-tested.
The application is installed and active on the gateway with empty policy sets;
both clients are unblocked and usable. Ubuntu packages needed for validation
remain installed. No Mac networking, firewall, route, SSH, or system setting was
changed; VMware Tools was used only to issue soft resets to the two client VMs.
