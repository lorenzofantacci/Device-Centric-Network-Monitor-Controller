# Security Policy

## Supported versions

Security fixes are maintained on the latest `1.3.x` release line on `main`.

## Reporting a vulnerability

Please report suspected security issues privately using GitHub's
**Security Advisories** workflow for this repository:

- Open the **Security** tab on GitHub and select **Report a vulnerability**.

Do not open public GitHub issues for unpatched vulnerabilities, and do not
include real packet captures, private keys, or sensitive network credentials in
reports.

## Security model and boundaries

DCNMC is designed for a single operator managing a Linux gateway:

- **Management surface:** The Flask web UI binds to IPv4 loopback (`127.0.0.1`)
  by default, validates `Host` headers, enforces per-process CSRF tokens on
  mutating routes, and supports optional operator login via
  `[web].password_hash_file`. Remote access is intended to use an SSH tunnel.
- **Process isolation:** The reference systemd unit runs under `DynamicUser=yes`
  with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `LimitCORE=0`, and only
  `CAP_NET_RAW` and `CAP_NET_ADMIN`.
- **Kernel enforcement boundary:** `nft`, `tc`, and `ip` commands use fixed
  argument lists with no shell execution. DCNMC reconciles only its own
  marker-verified `inet dcnmc` nftables table (`managed-by-dcnmc-v1`) and never
  flushes unrelated tables.
- **Privacy boundary:** DCNMC persists flow and device metadata only; packet
  payloads are never written to SQLite, logs, JSON, or the web UI. When
  optional nDPI classification is enabled, raw IPv4 bytes are passed transiently
  to the external pinned nDPI 5.0 shared library.

## Known trust boundaries and open hardening items

- DHCP leases, NDP neighbours, and Ethernet MAC addresses are unauthenticated
  LAN signals; MAC randomization intentionally creates new logical identities.
- Open hardening items (including per-source login throttling, transactional
  desktop app replacement, and scoped sudoers guidance for desktop guest
  actions) are tracked transparently in
  [docs/engineering-report.md](docs/engineering-report.md).
