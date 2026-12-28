# DCNMC gateway deployment plan (reversible, approval-gated)

**Scope:** deploy the integration-verified change set (identity hijack guard,
bounded device capacity, packet-current inactivity horizon, expiry-worker
resilience, snapshot/query performance work) to the physical Ubuntu 26.04
ARM64 gateway, with an explicit acceptance matrix and a tested rollback path.

**Not executed by this engagement.** Nothing in this plan runs until the
operator approves the downtime window. The active gateway is never touched by
this document.

## 0. Preconditions (all verified already)

- The change set applies cleanly: `git apply --check dcnmc-fix-all.patch` is
  clean against `a56348e` + the existing uncommitted work.
- 180 Python tests pass on macOS (4 expected native-nDPI skips); the same
  suite historically passes with zero skips on Ubuntu with native nDPI.
- Reference fixture replay is unchanged: 12 packets, 2 devices, 3 flows,
  0 errors, 0 ignored.
- Pre-integration backup of the whole dirty tree exists at
  `…/T/opencode/dcnmc-backup-20261210/` (tracked diff + tarball + SHA256).

## 1. Build stage (Mac, isolated)

```sh
# On the Mac, from an integration worktree (NOT the live checkout):
git apply dcnmc-fix-all.patch           # already applied there
# wheel build with the standard build frontend, as in every prior release:
python -m build --wheel --outdir dist/
shasum -a 256 dist/device_centric_network_monitor-*.whl
```

Record the wheel filename and SHA-256. Copy to the gateway via the existing
SSH alias (`nmc-gateway`).

## 2. Gateway backup stage (before any install)

```sh
# All commands on the gateway over the existing SSH session; sudo use is
# limited to what the service user already does.
sudo mkdir -p /var/backups/dcnmc-integration/$(date -u +%Y%m%dT%H%M%SZ)
BAK=/var/backups/dcnmc-integration/<ts>
sudo sqlite3 /var/lib/dcnmc/state.db ".backup '$BAK/state.db'"
sudo sqlite3 /var/lib/dcnmc/state.db "PRAGMA quick_check;"   # must be ok
sudo cp -a /etc/dcnmc /var/lib/dcnmc $BAK/ 2>/dev/null || true
sudo nft -j list ruleset | sudo tee $BAK/ruleset.json >/dev/null
sudo systemctl cat dcnmc | sudo tee $BAK/dcnmc.service >/dev/null
sudo cp /var/lib/misc/dnsmasq.leases $BAK/leases.txt 2>/dev/null || true
sudo cp $(which dcnmc | head -1) /dev/null 2>/dev/null || true   # record only
sudo pip show device-centric-network-monitor | sudo tee $BAK/pip-show.txt >/dev/null
shasum -a 256 $BAK/state.db $BAK/ruleset.json
```

Also record: `dcnmc --version`, `systemctl status dcnmc` snapshot, and the
currently installed wheel SHA (from `/opt/dcnmc/venv` metadata if present).

## 3. Install stage

```sh
# Stop the recorder cleanly (frees the DB), keep NAT/forwarding untouched:
sudo systemctl stop dcnmc
sudo /opt/dcnmc/venv/bin/pip install --no-deps --force-reinstall <wheel>
sudo systemctl start dcnmc
systemctl is-active dcnmc
```

The migration is the existing additive identity schema; the new keys
(`device_capacity`, `packet_current_address_seconds`) default on when absent
from the config, so no config edit is required. If the operator wants the old
non-expiring behavior explicitly, add
`packet_current_address_seconds = 0` to `[monitor]` before starting.

## 4. Acceptance criteria (all must pass before declaring success)

| # | Check | Command / method | Pass criterion |
|---|---|---|---|
| A1 | Service health | `systemctl is-active dcnmc`; `curl -s http://127.0.0.1:8080/healthz` | active; `ok: true` |
| A2 | Identity continuity | `SELECT COUNT(*) FROM devices; SELECT COUNT(*) FROM device_macs;` before vs after install | all pre-existing device ids and MACs retained |
| A3 | Flow history retained | `SELECT COUNT(*) FROM flow_history;` before vs after | identical count (10,000-row bound) |
| A4 | Policy persistence | `SELECT * FROM blocked_logical_devices; blocked_logical_destinations;` and `nft -j list table inet dcnmc` | desired rows unchanged; drop rules present for their current addresses |
| A5 | DHCP lease reading | service status `dhcp_error` null; `dhcp_active_leases` > 0 | no error; leases counted |
| A6 | LAN/WAN forwarding | client HTTPS to a WAN site, LAN DNS lookup | both succeed (NAT untouched) |
| A7 | Capture health | status `capture_socket.dropped` over a 60 s passive window | 0 drops on offered frames (small window; record the count either way) |
| A8 | Hijack negative test | from a lab client, spoof the blocked device's MAC with the victim's leased IP while a logical block is active; watch `nft list table inet dcnmc` counters and `current_ips` | victim's drop rule stays; no rule churn between spoof frames |
| A9 | Bounded state | insert 4,100 synthetic identities in a lab instance (not the gateway) | pruning keeps devices ≤ capacity; policy-anchored devices retained |
| A10 | Expiry behavior | lab instance: silent packet-sourced device older than `packet_current_address_seconds` | current released, evidence row kept, blocked/leased devices exempt |
| A11 | Desktop app | rebuilt bundle launched against the gateway dashboard via its existing SSH tunnel | map, device drawer, restrictions visible; no console errors |

A8/A9/A10 are lab-instance checks (the isolated QEMU lab or a scratch
directory instance on the gateway) — never destructive to production state.

## 5. Rollback (reversible by construction)

If any acceptance check fails:

```sh
sudo systemctl stop dcnmc
sudo /opt/dcnmc/venv/bin/pip install --no-deps --force-reinstall <previous wheel>
sudo systemctl start dcnmc
```

The additive schema means the previous build reopens the same database
without migration; no down-migration is needed. If the database itself must
be restored (only after a verified integrity failure, never for a normal
rollback):

```sh
sudo systemctl stop dcnmc
sudo cp $BAK/state.db /var/lib/dcnmc/state.db
sudo chown --reference=/var/lib/dcnmc/state.db.bak /var/lib/dcnmc/state.db  # or restore ownership per unit docs
sudo systemctl start dcnmc
```

Kernel state is owned exclusively by the `inet dcnmc` table (marker +
handle-verified); an external `table ip nat` and all operator rules are never
touched by install, install-failure, or rollback paths.

## 6. Explicit non-goals

- No downtime is scheduled by this engagement.
- No firewall or NAT edit outside the application's owned table.
- No config rewrite: the shipped defaults keep current behavior except the
  two bounded protections, which are operator-tunable.
- The physical gateway's dashboards/other agents keep running throughout.
