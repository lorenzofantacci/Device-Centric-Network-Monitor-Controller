# v1.2.0 release finalization — 2026-09-09

Branch `v1.2-ndpi`, based on released v1.1.0 `c29c706`. Physical gateway
acceptance covered implementation commit `00eb4e7`; commit `8b54947` recorded
that evidence. This record finalizes release metadata, documentation,
dependencies and artifacts. Merge and tag remain manual user actions.

## Automated and local validation

**Unit, fixture/PCAP replay and local integration on macOS ARM64, Python
3.12.2:** 128 tests passed with zero skips while the real native adapter was
enabled. Ruff 0.16.6 lint passed and its formatting check reported all 29 Python
files already formatted. `compileall`, strict validation of both example
configs, local Markdown-link validation, and `git diff --check` passed.

The deterministic reference replay saw and normalized 12 packets, with zero
errors or ignored packets, two logical devices and three active flows. Its
SHA-256 remained
`3c9d87fb242880f3db8b204f8240728aeed24def77827473c3de29ae96d41678`.
The fixture is synthetic TEST-NET traffic. These results are not privileged
Linux validation.

## Native macOS validation

The final local suite uses the real external nDPI adapter previously built from
the pinned source. Its linkage points to the external temporary `libndpi.5.0.0`
and Apple's system library; no native library is copied into the repository or
wheel. The four opt-in native tests cover controlled DNS/HTTP/unknown traffic,
repeat determinism, capacity and malformed input, 1,000 packet-budget
finalizations, and persistent metadata-only history. All four native tests
passed independently as well as within the 128-test suite; every replay/finalize
path released its native states and reported no classifier failure.

## Privileged Ubuntu gateway validation

The completed [gateway acceptance](acceptance-v1.2-gateway.md) remains the
authoritative privileged and physical record. It established Ubuntu 26.04
ARM64 deployment, additive v1.1 migration, native classification and unknown
semantics, 2,379-row restart preservation, address/control/policy behavior,
nftables ownership safety, routing/NAT preservation, packet accounting and
metadata privacy. It does not establish a physical DHCP transition, full
rollback, application ground truth, or a long-duration performance bound.

Release-finalization access to the gateway was read-only. On 2026-09-09 the
service was active and healthy, reported nDPI `5.0.0-1-375f99e` and a 1,208-byte
native flow struct, and retained the accepted hardening. No networking,
firewall, service, package or application state was changed.

## Physical-client validation

No new physical-client workload was requested or run. The accepted phone
block/unblock evidence remains 91/91 matching LAN/WAN packets before block,
907/0 during block and 564/564 after unblock; application drop counters rose by
1,002, replies resumed, and temporary policy was removed. This proves the
tested current-address control path, not a new physical DHCP transition or a
human-confirmed application-classification claim.

## Ubuntu package audit

The accepted apt transaction added 48 packages and updated `libbz2-1.0:arm64`
from `1.0.8-6build2` to `1.0.8-6ubuntu0.1`. The update is not an nDPI runtime
dependency.

Direct build-only inputs:

- `autoconf` 2.72-3.1ubuntu2
- `automake` 1:1.18.1-3build1
- `build-essential` 12.12ubuntu2.26.04.2
- `libpcap-dev:arm64` 1.10.6-1ubuntu1
- `libtool` 2.5.4-9
- `pkg-config:arm64` 2.5.1-4

The 42 transitive build/development additions were `autotools-dev`, `bzip2`,
`cpp`, `cpp-15`, `cpp-15-aarch64-linux-gnu`, `cpp-aarch64-linux-gnu`,
`dpkg-dev`, `g++`, `g++-15`, `g++-15-aarch64-linux-gnu`,
`g++-aarch64-linux-gnu`, `gcc`, `gcc-15`, `gcc-15-aarch64-linux-gnu`,
`gcc-15-base:arm64`, `gcc-aarch64-linux-gnu`, `libasan8:arm64`,
`libcc1-0:arm64`, `libcrypt-dev:arm64`, `libdbus-1-dev:arm64`, `libdpkg-perl`,
`libgcc-15-dev:arm64`, `libgomp1:arm64`, `libhwasan0:arm64`,
`libibverbs-dev:arm64`, `libisl23:arm64`, `libitm1:arm64`, `liblsan0:arm64`,
`libmpc3:arm64`, `libnl-3-dev:arm64`, `libnl-route-3-dev:arm64`,
`libpcap0.8-dev:arm64`, `libpkgconf7:arm64`, `libstdc++-15-dev:arm64`,
`libsystemd-dev:arm64`, `libtsan2:arm64`, `libubsan1:arm64`,
`lto-disabled-list`, `m4`, `make`, `pkgconf-bin`, and `pkgconf:arm64`. Exact
versions remain in the accepted root-only `packages-delta.json` evidence.

Runtime finding: none of those 48 additions is required by the service's
native libraries. `ldd` showed the adapter resolving the sibling external
`libndpi.so.5`, libc and libm; `libndpi.so.5` itself resolves libc and libm.
The optional `ndpiReader` also resolves pre-existing system libpcap, libibverbs,
libdbus, libnl and libsystemd runtime libraries. No host libgcrypt is used.

An apt dry-run proposed removing 23 direct/transitive development packages:
`autoconf`, `automake`, `autotools-dev`, `build-essential`, the four installed
`g++` packages, `libcrypt-dev`, `libdbus-1-dev`, `libibverbs-dev`, both libnl
development packages, both libpcap development packages, `libpkgconf7`,
`libstdc++-15-dev`, `libsystemd-dev`, `libtool`, `m4`, `pkg-config`, `pkgconf`,
and `pkgconf-bin`. Other compiler packages were retained by apt's current
dependency state. No package was removed. The host-specific lean procedure and
required post-removal checks are in [nDPI integration](ndpi.md).

## Licensing, distribution and hardening

Original DCNMC Python, templates, tools and C shim remain MIT. The external
nDPI library is tag 5.0, commit
`375f99ef9fb4999d778b57bbeece171b3fa9fba6`, reporting
`5.0.0-1-375f99e`, and its library/header boundary is
LGPL-3.0-or-later. `THIRD_PARTY_NOTICES.md` and the incorporated LGPL/GPL texts
are included in distributions. nDPI source or binaries are not bundled in the
wheel; the source archive contains only the original shim and reproducible
build instructions for the external dependency.

The complete v1.1.0-to-v1.2.0 systemd diff adds only the explanatory native
privacy comment and `LimitCORE=0`. `DynamicUser`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, `NoNewPrivileges`, the address-family restriction,
and the narrow `CAP_NET_RAW CAP_NET_ADMIN` bounding/ambient capabilities remain
unchanged. No weakening was introduced for nDPI.

## Final artifact

Built from clean commit `e3e332cedc94876d4fbffa33e100435341c2e8ae` with
Python 3.12.2, build 1.6.0, setuptools 84.0.0 and wheel 0.48.0:

- Wheel: `device_centric_network_monitor-1.2.0-py3-none-any.whl`, 63,810 bytes.
- SHA-256: `46ca1ea56308e78bfb73ee190559f52c7ab3a69a37eb0ee5c8b0f683f5b62d8b`.
- Core Metadata 2.4: name `device-centric-network-monitor`, version `1.2.0`,
  Python `>=3.11`, `License-Expression: MIT`, dependencies `Flask>=3.0,<4` and
  `scapy>=2.6,<3`, and the expected optional Ruff development dependency.
- Wheel metadata: `Root-Is-Purelib: true`, tag `py3-none-any`; archive integrity
  passed for all 27 members. All five templates, the stylesheet, project source,
  MIT license, third-party notice and LGPL/GPL texts are present. No native
  object, archive, shared library or upstream nDPI source is present.
- A separately audited source archive,
  `device_centric_network_monitor-1.2.0.tar.gz`, had SHA-256
  `a9a3bd0b33217b5679c4138e0bf12084a65609f60437ec1cb3f13f0532a8fc56`.
  It contains the original MIT shim, build scripts, controlled fixtures and
  notices, but no nDPI source tree or native binary.

The exact wheel installed with its declared dependencies into a new virtual
environment. `pip check` reported no broken requirements. With the repository
absent from its import path, both distribution and runtime versions reported
`1.2.0`, and `gateway_monitor` loaded from the isolated `site-packages`.
Installed-wheel strict config validation passed. Its reference replay produced
12/12 normalized packets, zero errors/ignored packets, two devices and three
active flows. Its controlled real-native replay reported healthy nDPI
`5.0.0-1-375f99e`, HTTP/DNS/Unknown, separate `example.test` DNS context, zero
failures and zero native states at EOF.

## Known limits and disposition

- IPv4 and TCP/UDP flow metadata only; no fragment or stream reassembly,
  payload retention, TLS decryption, domain blocking or security verdicts.
- DNS and nDPI are separate evidence, not human-activity or content proof.
  Encrypted traffic, ECH, encrypted DNS, relays, tunnels, shared CDNs and short
  flows can limit or prevent classification; unknown remains valid.
- Active counters/rates/flows/DNS are process state. Only bounded completed
  summaries, identity/address observations and desired policy persist.
- Replay ignores backward event timestamps; live capture counts them with
  monotonic clock clamping and does not learn regressed DNS context.
- Rollback was preflighted, not executed. No new physical DHCP transition,
  long-duration retention/throughput test or production performance bound is
  claimed.

All release checks passed. v1.2.0 is ready for the user to merge and tag
manually. No merge, push or tag is part of this finalization.
