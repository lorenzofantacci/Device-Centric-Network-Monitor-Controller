# Third-party notices

DCNMC original Python, C shim, templates and tools remain MIT licensed.
MIT does not relicense nDPI or its dependencies.

The optional classifier targets **nDPI 5.0**, upstream commit
`375f99ef9fb4999d778b57bbeece171b3fa9fba6` (tag `5.0`).
Copyright (C) 2011–25 ntop.org and the upstream contributors.
The library and headers used by the adapter specify **LGPL-3.0-or-later**.
The upstream Python binding and reader at this pin also have LGPL-3.0-or-later
headers; neither is copied into DCNMC. The reader is an acceptance reference,
not the runtime backend. nDPI 6.0's changed component/commercial licensing is
outside this supported dependency pin.

Sources and exact notices:

- [Pinned source](https://github.com/ntop/nDPI/tree/375f99ef9fb4999d778b57bbeece171b3fa9fba6)
- [Library header grant](https://github.com/ntop/nDPI/blob/375f99ef9fb4999d778b57bbeece171b3fa9fba6/src/include/ndpi_api.h)
- [LGPL text](third_party/NDPI-LGPL-3.0.txt)
- [GPL text incorporated by LGPL](third_party/GPL-3.0.txt)

`libdcnmc_ndpi.so` links dynamically to the user's external `libndpi.so`.
DCNMC wheels are pure Python and contain neither shared library. The source
archive includes the original shim source/build instructions and these notices.
Users can rebuild the adapter or substitute an interface-compatible modified
library; no signature/anti-tamper restriction prevents this. The API/version
check guards ABI compatibility, not library authenticity.

The pinned upstream tree includes separately attributed third-party code
(e.g. MIT hash/cache code, BSD libinjection code, Apache-2.0 crypto code and
LGPL components). Build the unmodified upstream source and preserve its notices.
The default build uses upstream bundled crypto, not host libgcrypt. The
reference reader uses system libpcap; retain distribution copyright files when
distributing those binaries. An explicit upstream --with-local-libgcrypt build
would add separate libgcrypt/libgpg-error dependencies and notices. We do not distribute those components in DCNMC artifacts.

Anyone conveying native binaries/combined installations must include applicable
license texts and notices and meet corresponding-source/relinking obligations.
A link to this repository is not a substitute for the corresponding source of
any modified library. Preserve the exact upstream source and build settings
alongside a native installation intended for redistribution. See the reproducible
build and replacement instructions in [nDPI integration](docs/ndpi.md).
