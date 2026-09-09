# Validation and acceptance

> v1.2 Ubuntu ARM64 migration, live classification, restart and control checks
> passed: [gateway acceptance and limitations](acceptance-v1.2-gateway.md).
>
> v1.2 branch extension: see [nDPI integration and recent history](ndpi.md)
> for the pinned dependency, lifecycle, additive schema, upgrade/rollback,
> privacy boundaries and acceptance procedure. Earlier acceptance records
> describe their named release, not validation of the new classifier.

## v1.1 DHCP identity acceptance

This acceptance passed on the real Ubuntu gateway for v1.1.0; the concise
release evidence is in
[`acceptance-v1.1.0.md`](acceptance-v1.1.0.md). The procedure below remains the
repeatable acceptance test after material deployment changes. Its results are
privileged Linux/physical evidence, not claims made by local fixtures.

```bash
sudo systemctl status dnsmasq.service dcnmc.service
sudo cat /var/lib/misc/dnsmasq.leases
ip neigh show dev enx6c1ff7eb5071
curl --fail http://127.0.0.1:8080/healthz | python3 -m json.tool
sudo tcpdump -ni enx6c1ff7eb5071 -e "host $TEST_DEVICE_IP"
```

1. Connect one Wi-Fi device through the bridged AP and confirm its active
   dnsmasq lease, neighbor entry, observed MAC, and current IP agree.
2. Open the DCNMC UI through the loopback SSH tunnel. Confirm exactly one
   logical row, generate traffic, and confirm rates/counters/flows increase.
3. Produce a controlled address change for the same MAC (or temporarily use a
   reviewed fixture lease file in a non-production test configuration). Confirm
   one logical device remains, the new address is current, the prior address is
   historical, and flow detail retains the address observed on each flow.
4. Block that logical device, change its DHCP address again, and inspect:

   ```bash
   sudo nft list set inet dcnmc blocked_devices
   sudo nft list table inet dcnmc
   ```

   The new current IP must replace the stale IP. Independently verify forwarded
   access fails for the blocked device and another device remains usable.
5. Unblock, restart both services, and confirm identity/address history survives
   while live traffic counters correctly restart from zero:

   ```bash
   sudo systemctl restart dnsmasq.service dcnmc.service
   sudo journalctl -u dnsmasq.service -u dcnmc.service -n 200 --no-pager
   curl --fail http://127.0.0.1:8080/healthz | python3 -m json.tool
   ```

Record the lease rows, MAC/IP transition, UI evidence, nft set contents,
independent packet observations, and post-restart result. Do not include packet
payloads or private data beyond what is necessary for acceptance.

## Evidence status

The v1.1 identity milestone passed privileged physical acceptance on the real
Ubuntu gateway. The additive migration, constrained service, live lease-file
integration, identity continuity across three DHCP addresses, UI and flow
evidence, policy movement to the current address, unblock recovery, and restart
persistence all passed. See
[`acceptance-v1.1.0.md`](acceptance-v1.1.0.md).

As of 2026-09-03, the privileged acceptance matrix passed on the documented
Ubuntu 26.04 LTS ARM three-VM lab. The detailed command evidence, hashes,
comparisons, baseline-firewall variance, and cleanup state are in
[`acceptance-2026-09-03.md`](acceptance-2026-09-03.md).

| Area | Evidence |
|---|---|
| Configuration and safety validation | Local unit tests + privileged Linux gateway validation |
| Packet normalization and accounting | Synthetic packets + committed PCAP + exact live-PCAP/tshark comparison |
| Device attribution and flow lifecycle | Unit tests + committed PCAP + two-client live traffic |
| UI, CSRF, health, SQLite persistence | Local integration + privileged restart/failure tests |
| nftables command/ruleset generation | Unit tests + real nftables enforcement/collision tests |
| macOS live capture | Not attempted; not the supported environment |
| Linux live capture and capabilities | Passed on Ubuntu 26.04 LTS ARM |
| Two-client routing/NAT | Passed on Ubuntu 26.04 LTS ARM |
| Real nftables enforcement/reboot persistence | Passed on Ubuntu 26.04 LTS ARM |
| tcpdump/Wireshark comparison | Passed exactly on ordered live PCAP |
| v1.1 physical identity migration and DHCP continuity | Passed on the real Ubuntu gateway |
| v1.1 logical block following a DHCP address change | Passed on the real Ubuntu gateway |

Passing local tests is necessary but does not complete the Linux acceptance
section below.

## A. Local deterministic checks

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
ruff check src tests tools
ruff format --check src tests tools
python -m unittest discover -s tests -v
python -m compileall -q src tests tools
dcnmc check-config --config config.example.toml
dcnmc replay --config config.example.toml \
  --pcap tests/fixtures/reference.pcap --pretty
shasum -a 256 tests/fixtures/reference.pcap
```

Expected fixture SHA-256:

```text
3c9d87fb242880f3db8b204f8240728aeed24def77827473c3de29ae96d41678
```

Replay must report 12 packets, devices `10.0.10.11` and `10.0.10.12`, a closed
Client A TCP flow, and separate Client B flows even though it contacts the same
TCP endpoint and source port.

## B. Privileged Linux gateway acceptance

Run this only after completing `docs/installation.md`. Keep VMware console
access and a snapshot. Replace interface variables after inspecting the VM:

```bash
WAN_IF=enp2s0
LAN_IF=enp26s0
CLIENT_A=10.0.10.11
CLIENT_B=10.0.10.12
CAPTURE_USER=$(id -un)
CAPTURE_GROUP=$(id -gn)
```

These variable names are deliberately task-specific. Do not substitute broad
system variables such as `HOME`.

### 1. Topology and persistence

On the gateway:

```bash
ip -br address
ip route
sysctl net.ipv4.ip_forward
sudo nft list table inet dcnmc_gateway_filter
sudo nft list table ip dcnmc_gateway_nat
systemctl is-enabled nftables.service dcnmc.service
systemctl is-active nftables.service dcnmc.service
curl --fail http://127.0.0.1:8080/healthz
```

On each client:

```bash
ip -br address
ip route
ping -c 3 10.0.10.1
ping -c 3 1.1.1.1
```

Acceptance: each client has one default route through `10.0.10.1`; both reach
the gateway and Internet; health reports no fatal capture error.

Reboot all three VMs, rerun the commands, and require the same result. A service
restart alone does not prove forwarding/NAT persistence.

### 2. Independent LAN/WAN NAT capture

On the gateway, in separate terminals:

```bash
sudo timeout 60 tcpdump -i "$LAN_IF" -nn -s 0 \
  -w /tmp/dcnmc-lan.pcap "host $CLIENT_A or host $CLIENT_B"
sudo timeout 60 tcpdump -i "$WAN_IF" -nn -s 0 \
  -w /tmp/dcnmc-wan.pcap
```

While they run, generate distinct TCP and UDP traffic from both clients. Use a
controlled WAN-side test server where possible:

```bash
curl --max-time 10 http://TEST_SERVER_IPV4:TEST_TCP_PORT/
iperf3 --client TEST_SERVER_IPV4 --udp --time 5 --bitrate 1M
```

Some Ubuntu AppArmor profiles allow tshark to read operator-owned temporary
captures but deny a `/tmp` PCAP owned by tcpdump, even when its mode is 0644.
Make only these known test captures operator-owned before invoking tshark:

```bash
sudo chown -- "$CAPTURE_USER:$CAPTURE_GROUP" \
  /tmp/dcnmc-lan.pcap /tmp/dcnmc-wan.pcap
```

Inspect:

```bash
tcpdump -nn -r /tmp/dcnmc-lan.pcap
tcpdump -nn -r /tmp/dcnmc-wan.pcap
```

Acceptance: LAN capture contains each private client address. Corresponding WAN
traffic uses the gateway's WAN address after masquerading. Traffic from both
clients is present and distinguishable on LAN.

### 3. Exact packet and IP-byte comparison

Replay the independent LAN capture through the application:

```bash
/opt/dcnmc/venv/bin/dcnmc replay \
  --config /etc/dcnmc/config.toml \
  --pcap /tmp/dcnmc-lan.pcap --pretty \
  > /tmp/dcnmc-replay.json
```

For Client A upload:

```bash
tshark -r /tmp/dcnmc-lan.pcap \
  -Y "ip.src==$CLIENT_A" -T fields -e ip.len \
  | awk '{ packets += 1; bytes += $1 } END { print packets, bytes }'
```

For Client A download:

```bash
tshark -r /tmp/dcnmc-lan.pcap \
  -Y "ip.dst==$CLIENT_A" -T fields -e ip.len \
  | awk '{ packets += 1; bytes += $1 } END { print packets, bytes }'
```

Repeat for Client B and compare with `/tmp/dcnmc-replay.json`. Acceptance
requires exact packet and `ip.len` totals for supported IPv4 packets. Any
discrepancy must be explained by an explicit filter/fragment/parser limitation,
not rounded away.

Use Wireshark Conversations or:

```bash
tshark -r /tmp/dcnmc-lan.pcap -q -z conv,tcp -z conv,udp
```

Compare endpoints, directions, and counts with application flows. Application
flow counts can differ only where the documented timeout/generation definition
differs; record the exact reason.

Confirm the capture's packet timestamps are non-decreasing before claiming an
exact replay comparison. The documented monotonic event-time policy ignores a
packet delivered after a newer timestamp and reports it through
`packets_ignored`; reorder or recapture rather than silently accepting a count
discrepancy.

### 4. Whole-device enforcement

Open the UI through the SSH tunnel. Block Client A, then inspect:

```bash
sudo nft list table inet dcnmc
```

Acceptance requires behavioral evidence:

- Client A cannot establish or continue forwarded Internet traffic.
- Client B continues TCP and UDP traffic.
- Unblocking Client A restores its traffic.

Capture the attempted packets with tcpdump and inspect nft rule counters before
and after. Do not claim enforcement from the UI state alone.

### 5. Exact destination enforcement

Choose a stable IPv4 test endpoint and record it as `TEST_SERVER_IPV4`.

1. Confirm both clients reach it.
2. In the Client A view, block that exact address.
3. Confirm Client A cannot reach it.
4. Confirm Client A still reaches an unrelated destination.
5. Confirm Client B still reaches the blocked-for-A address.
6. Remove the pair restriction and confirm Client A recovers.
7. Confirm the corresponding pair appears/disappears in
   `sudo nft list table inet dcnmc`.

Domain names are not acceptable for this test; v1 controls exact IPv4 addresses.

### 6. Reconciliation and restart

Apply one device and one destination restriction, then:

```bash
sudo systemctl restart dcnmc.service
sudo systemctl status dcnmc.service
sudo journalctl -u dcnmc.service -n 100 --no-pager
sudo nft list table inet dcnmc
sudo nft --json --handle list tables
```

Acceptance: both desired restrictions remain in SQLite and are reconstructed in
nftables. The JSON table object for `inet dcnmc` must contain comment
`managed-by-dcnmc-v1` and a positive handle. Remove the restrictions through the
UI and verify normal traffic.

Create a disposable same-named table only in a snapshotted test VM after first
stopping the service, give it no ownership comment, and restart the service.
Acceptance: the service fails safely and the table remains byte-for-byte
unchanged. Delete the disposable table after recording the result, then restart
the service and require successful reconciliation. This collision test must
never be run against an administrator table whose ownership is uncertain.

### 7. Final evidence record

Record in `AGENT_LOG.md` or a release validation note:

- Ubuntu/kernel/Python/nft versions;
- actual interface names and subnet;
- test PCAP hashes;
- packet/byte comparisons;
- TCP/UDP scenario results;
- nft table before/after each action;
- service restart and VM reboot results;
- any packet loss, unsupported fragments, or discrepancies.

Only after every acceptance item passes should the README identify the exact
validated Ubuntu release and link a dated evidence record. A run on another
release or architecture is compatibility evidence, not a replacement for that
record.
