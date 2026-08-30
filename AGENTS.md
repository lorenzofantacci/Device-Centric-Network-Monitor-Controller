# Autonomous implementation policy

## Objective

Finish the smallest technically honest v1 of the device-centric Linux gateway
network monitor/controller described in `IMPLEMENTATION_PLAN.md`.

## Scope contract

- Supported runtime: one documented Ubuntu LTS Linux gateway with one WAN and
  one Ethernet LAN interface.
- Network scope: IPv4, a configured private subnet, and statically assigned
  client addresses. The gateway itself is excluded from device attribution.
- Observation scope: Ethernet/IPv4 packet metadata, TCP/UDP bidirectional flow
  aggregation, directional IP-byte/packet accounting, and opportunistic
  plaintext DNS context.
- Interface scope: a small server-rendered web interface bound to loopback by
  default.
- Control scope: block/unblock one client IPv4 address and block/unblock one
  exact destination IPv4 address for that client through an application-owned
  nftables table.
- Explicit exclusions: IPv6, payload retention, TCP stream reassembly, TLS
  decryption, DPI/application identification, domain blocking, DHCP/DNS server
  duties, remote multi-user access, security verdicts, and production-scale
  performance claims.

## Autonomous working policy

- Work in dependency order and resolve routine ambiguity in favor of the
  smallest implementation satisfying the scope contract.
- Write tests with each component. Preserve both live-capture and deterministic
  PCAP-replay paths.
- Use libraries for packet decoding/capture and web serving; keep attribution,
  flow, aggregation, and policy semantics explicit in project code.
- Continue through failures by inspecting, diagnosing, fixing, and retesting.
- Maintain `AGENT_LOG.md` with decisions, milestones, tests, and unresolved
  environmental validation.
- Make logical commits on the current implementation branch. Do not modify,
  merge into, push, or tag `main` without explicit permission.

## Safety and validation policy

- Never change persistent host routing, forwarding, interfaces, or firewall
  state on macOS.
- Never construct nftables commands through a shell. Pass a fixed argument list
  and validated ruleset input to the configured `nft` executable.
- The application may replace only its own dedicated nftables table. It must not
  flush or alter unrelated tables or rules.
- Label evidence as one of: unit, fixture/PCAP replay, local integration, or
  privileged Linux gateway validation.
- Never describe fixture or macOS results as privileged Linux validation.
- Linux-only behavior must be implemented and documented even when it cannot be
  executed locally.

## Definition of complete implementation work

- All locally runnable tests pass.
- The diff against `main` has been inspected and adversarially reviewed.
- Remaining Linux/VM claims are listed with exact acceptance commands.
- Documentation states verified behavior and limitations without aspirational
  claims.

