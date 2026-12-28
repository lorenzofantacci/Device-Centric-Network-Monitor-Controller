# QEMU gateway lab

DCNMC can start a prepared ARM64 Linux gateway using a private QMP socket. The
guest runs as the Mac user in the background. Its persistent QCOW2 disk and EFI
variables are separate from the macOS application and from Fusion. The desktop
discovers an ephemeral IPv4 loopback management forward from the owned QEMU
instance. In Ubuntu, a restricted relay binds only to the user-mode WAN
interface and forwards to the dashboard on guest loopback.

The Settings pane selects the appliance. Connections displays actual guest
readiness and provides a shutdown control. Closing or quitting the desktop
leaves the daemon running. Use **Shut down gateway** to request Ubuntu's normal
poweroff. If poweroff times out, the app reports the failure and leaves the VM
running. Its previous owner can be checked using the private QMP socket and
process receipt. The production VMware settings and the experimental Apple
Virtualization app use independent settings.

## Prepare a local development build

Provide the official Ubuntu 24.04 ARM64 cloud image, verified using Canonical's
signed checksums, a wheel built from the development tree, and a known QEMU
development install. These build-time inputs are staged on the Mac. The app
does not use Homebrew at runtime when a relocatable QEMU runtime is bundled.

```sh
python3 desktop/qemu/stage-runtime.py /opt/homebrew/opt/qemu "$STAGED_RUNTIME"
DCNMC_QEMU_LAB_BUILD=1 DCNMC_QEMU_RUNTIME_BUNDLE="$STAGED_RUNTIME" \
    desktop/build-app.sh "$HOME/Applications/DCNMC QEMU Lab.app"
desktop/qemu/prepare.sh "$APPLIANCE" "$VERIFIED_QCOW2" "$WHEEL_DIRECTORY" "$STAGED_RUNTIME"
```

In Settings, select **Open isolated QEMU appliance…** and choose the prepared
directory. On first boot, cloud-init installs the wheel, builds the pinned nDPI
shim, and installs an appliance-only iproute2 6.18.0 `tc`. It needs Internet
access for this build. Later boots use the installed services and persistent
data. This is an appliance builder for development and acceptance. A production
release still needs a controlled prebuilt image or first-launch template
installation, signing and clean-host acceptance.

On Ubuntu 24.04, the stock HTB class listing can be plain text even with
`tc -j`. DCNMC now reports the unsupported readback before creating its queues.
Use **Preserve existing root queue** with the newer tool. The dedicated mode
continues to enforce ownership by refusing an existing root qdisc.

The privileged shaping test is run only inside the disposable QEMU Linux guest
with iperf3 and the current application installed:

```sh
unshare --mount --propagation private --net \
    /opt/dcnmc/venv/bin/python -u /opt/dcnmc/shaping-acceptance.py
```

Use the fixture at `tests/shaping_acceptance.py`. It constructs a private dual
stack gateway, a receiver and two clients. It checks receiver throughput, HTB
priority under contention, counters, a reopened policy receipt, recovery from
loss of owned kernel state, and preservation of the pre-existing fq_codel queue.

## USB qualification and signing

| Role | Model | USB ID | Recorded Linux driver |
| --- | --- | --- | --- |
| WAN | Realtek RTL8153 Gigabit Ethernet | `0bda:8153` | `r8152` |
| LAN | ASIX AX88179B USB 3 Gigabit Ethernet | `0b95:1790` | `cdc_ncm` |

macOS 26.5.1 reports VMware as exclusive owner for both devices and a capture
entitlement requirement for both. No other matching adapter was available.
To qualify both roles without production downtime, use one spare RTL8153
`0bda:8153` and one spare AX88179B `0b95:1790`. Prefer the same hardware and
firmware revisions and identifiable serials. Use USB vendor/product plus serial
for host selection. Verify the permanent MAC and link independent of the USB
bus number, and reject ambiguous serials. Confirm macOS driver ownership before
and after capture, then exercise attach, detach, hot replug, guest restart and
host wake on a separate Ethernet link.

The local QEMU executable has `com.apple.security.hypervisor`. Apple documents
`com.apple.vm.device-access` for IOUSBHost capture. The Darwin libusb backend
checks capture authorization before it can detach a bound driver. The exact
capture path for a signed build still needs a spare-device test. The app's
normal workflow should neither disable platform protections nor rely on a
privileged general-purpose QEMU process.

QEMU is GPLv2 overall with components under additional licences. Keeping QEMU
as a separate executable controlled over QMP lets the desktop and hypervisor
remain separately built programs. A distributable runtime needs the exact
corresponding source, patches and build scripts, and licence notices for QEMU,
its shipped libraries and firmware. The appliance separately needs package
source, nDPI notices, and Ubuntu redistribution and trademark review if shipping
a modified image. An unchanged verified upstream image plus local
provisioning is another distribution path. For direct Mac distribution, sign
nested code and the app with Developer ID and Hardened Runtime, notarize, and
test on a separate Mac. Local ad hoc signing only verifies this development
bundle.

[QEMU licence](https://www.qemu.org/docs/master/about/license.html) ·
[Apple USB capture entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.vm.device-access) ·
[Darwin libusb implementation](https://github.com/libusb/libusb/blob/master/libusb/os/darwin_usb.c) ·
[Apple distribution signing](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac) ·
[Canonical IP policy](https://canonical.com/legal/intellectual-property-policy)

## Physical migration and rollback

1. Qualify both spare adapters and the full dual-stack policy path. Verify
   hardware recovery and cold boot before requesting a cutover window. Confirm
   the same physical WAN MAC may continue to use any existing upstream provider
   registration.
2. While the VMware gateway still serves traffic, inventory the installed
   wheel and nDPI version, interface roles, leased addresses, gateway IP, COVR
   management and SSID, and the service and recorder settings. Produce a
   consistent SQLite backup with the existing `dcnmc backup` command. Back up
   the application configuration, netplan, dnsmasq settings and leases,
   application-owned nftables provisioning, service units, diagnostic recorder
   data and VM configuration. Verify inventory and copy hashes. Restore a copy
   inside an isolated test guest and compare record counts, device IDs, policies,
   history and classification. Leave the physical gateway operating.
3. After explicit downtime approval, take a final backup with writes quiesced.
   Shut down the old guest and release both adapters. Attach the same hardware
   to the replacement. Map WAN and LAN by serial and MAC. Preserve the WAN
   hardware identity and the COVR configuration. Keep one DHCP server and one
   active gateway on the physical LAN. Verify routing, DHCP, DNS, NAT, COVR
   clients, history and policy counters before acceptance.
4. On a failed check, shut down the replacement and release both adapters.
   Reattach them in their recorded roles to the unchanged VMware appliance.
   Boot it and verify upstream IPv4/HTTPS, DHCP, DNS, per-device capture, dashboard
   state and diagnostics. Keep any data collected by the replacement as a
   separate backup for later review.

## Platform boundary

The Linux engine, state schema, virtio appliance and QMP commands are distinct
from macOS signing, HVF, Unix-socket ownership and SwiftUI. On Windows/x86-64,
an x86-64 image and WHPX would replace this ARM64/HVF configuration. Use a
Windows-native private transport and process supervisor for QMP, with the
current dashboard's web content embedded in the desktop. Windows USB capture
and Windows lifecycle acceptance are separate engineering work.

[QEMU WHPX documentation](https://www.qemu.org/docs/master/system/whpx.html)

## Standalone local bundle

Build a signed local test bundle with a verified unmodified Ubuntu image, the
application wheel and the staged runtime. Template creation happens on the
build Mac.

```sh
desktop/qemu/template.sh "$TEMPLATE" "$VERIFIED_QCOW2" "$SHA256" \
    "$WHEEL_DIRECTORY" "$STAGED_RUNTIME" 1.2.0-standalone.1
DCNMC_QEMU_LAB_BUILD=standalone DCNMC_QEMU_RUNTIME_BUNDLE="$STAGED_RUNTIME" \
    DCNMC_QEMU_TEMPLATE_BUNDLE="$TEMPLATE" \
    desktop/build-app.sh "$HOME/Applications/DCNMC Standalone Lab.app"
```

First launch verifies the bundled runtime and resource digests, checks the
standalone QCOW2, allocates a private persistent appliance and boots it. The
installation is staged beside its destination. A failed checksum or disk
preparation leaves the final directory unpublished. Existing appliance files
are retained across relaunch and desktop updates. In-guest release upgrades
still need an offline backup, upgrade and rollback transaction.

The verified local source and licence material includes the exact QEMU
11.1.4 archive and checksum, QEMU's formula and licence texts, EDK2 notices,
and a 25-formula host dependency inventory with installed recipes, available
licence files and binary digests. Regenerate the inventory with
`compliance-inventory.py ORIGINAL_RUNTIME STAGED_RUNTIME OUTPUT`. A release
still needs its complete corresponding-source deliverables for the
dependency closure and firmware, clean-host signing and notarization.

## Physical qualification gate

The candidate uses QEMU's restricted management-only network with a static
`10.0.2.15/24` address, no management default route, an empty xHCI controller
and the real gateway configuration staged by `physical-profile.py`. The
preflight imports a copy of the physical databases, compares every table
count, and checks dnsmasq and nftables before exposing the loopback dashboard.
A capture-unavailable health response is expected until the ASIX LAN is
attached.

Before any physical handoff, verify both adapters are connected to Fusion.
On the existing Ubuntu gateway, confirm the Realtek WAN default route,
`10.0.10.1/24` on the ASIX LAN, DHCP and DNS, successful gateway HTTPS, and
active DCNMC and recorder services. Verify Mac HTTPS independently on
`en0`. Keep the VMware guest, disks and VM configuration intact.

After explicit approval, the **covr point A** clients may lose Internet
forwarding, DNS, DHCP renewals, capture and enforcement while the adapters
change owners. The access point remains powered. The Mac uses its independent
Wi-Fi connection. Abandon the trial immediately if QEMU cannot claim either
adapter, the WAN lease or secure request fails, or the gateway cannot recover
the LAN. Release candidate ownership, reattach both adapters to the
unchanged VMware guest, and repeat the checks in the preceding paragraph.

On the first rehearsal, Fusion was powered off and the adapters were free
on the Mac. Starting the VM restored SSH and both DCNMC services. The
guest still lacked both USB Ethernet interfaces. The physical restore of
working forwarding therefore remains an acceptance gate.
