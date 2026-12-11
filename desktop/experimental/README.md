# DCNMC Native Lab

An experimental Apple Virtualization provider for DCNMC on Apple Silicon. The
separate macOS application uses the existing dashboard and a validated DCNMC
wheel. It creates two Ubuntu guests with their own disks and database.

```text
DCNMC Native Lab.app ── virtio socket 4040 ── Ubuntu gateway ── Apple virtual NAT
                                               │ dcnlan
                                               │ isolated virtual Ethernet
                                               │ dcnclient
                                          Ubuntu client
```

The test LAN uses IPv4 addresses in `172.28.50.0/24`. No production DB, VMware
disk, router configuration, Wi-Fi adapter, or physical Ethernet adapter is used.
The app renders the dashboard via an ephemeral IPv4 loopback listener. The guest
accepts virtio socket connections from the host CID and forwards only to its
loopback dashboard. Processes running as a local user can reach the ephemeral
HTTP port. Treat the lab as single-user with disposable data.

## Build and run

Use an Apple Silicon Mac with the Command Line Tools, Python 3, and `qemu-img`.
Obtain the Ubuntu 24.04 ARM64 server cloud image and verify it with Canonical's
`SHA256SUMS`. Put one validated DCNMC wheel in a separate input directory. Do
not point the lab at the physical gateway's installed files.

```sh
desktop/experimental/build-app.sh "$HOME/Applications/DCNMC Native Lab.app"
desktop/experimental/prepare.sh "$LAB_DIR" "$VERIFIED_IMAGE" "$WHEEL_DIR"
```

Open **DCNMC Native Lab**. Choose the newly prepared directory, then click
**Start**. First boot needs Internet access for Ubuntu packages, Python
dependencies, and a build of the repository's pinned nDPI revision. **Show
Logs** opens the lab directory. Review `gateway.log` and `client.log` if
startup fails. **Stop** and **Quit** request guest shutdown. Closing the window
keeps the appliance running with the app process still open. The process must
remain running. The experiment installs no login item or system daemon.

For headless acceptance after preparing a lab:

```sh
"$HOME/Applications/DCNMC Native Lab.app/Contents/MacOS/DCNMCNativeLab" --verify "$LAB_DIR"
```

This checks the dashboard over vsock, verifies independently attributed traffic
in both directions for the client MAC and IPv4 address, and requests both guests
to shut down. The client serial log records the DHCP address, route, and
certificate-validated HTTPS result. `--acceptance` keeps the same loopback
dashboard open for a three-minute policy test before shutdown. Use disposable
policies in this lab.

## Physical connectivity

The test Mac has macOS 26.5.1 and SDK 15.2. The provider's
`--capabilities "$LAB_DIR"` command probes bridge configuration without
starting a VM. Native bridging needs Apple's restricted
`com.apple.vm.networking` entitlement. Apple's native USB passthrough
configuration was absent on this host. Apple documents it as introduced in
macOS 27 and lists a USB accessory entitlement for claiming devices.

The Homebrew QEMU build can start an ARM64 HVF process and exposes QMP, vmnet
backends, and a libusb host-device backend. Attaching either production Ethernet
adapter would require a handover from VMware and may require host permission to
claim the USB device. A test with a spare, matching adapter and a separate link
is the practical way to assess QEMU USB capture without disrupting the baseline.

[Canonical ARM64 image and checksums](https://cloud-images.ubuntu.com/releases/noble/release/) ·
[Apple bridge entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.vm.networking) ·
[Apple USB API availability](https://developer.apple.com/tutorials/data/documentation/virtualization/vzusbpassthroughdeviceconfiguration.json) ·
[QEMU USB documentation](https://www.qemu.org/docs/master/system/devices/usb.html)

## Feasibility results on this Mac

- Apple Virtualization booted Ubuntu and served DCNMC over virtio sockets.
  The app opened the existing dashboard, showed a DHCP-attributed client with
  live bidirectional counters, and continued to answer while its window was
  closed. A second process was denied ownership of the same appliance. An
  earlier trial hit a Linux kernel fault on the test client and a separate
  trial reported an ext4 checksum error. The isolated native lab still needs
  repeated boot and storage reliability acceptance.
- A separate QEMU/HVF comparison used the same validated wheel and Ubuntu
  image with an isolated Unix-socket LAN and loopback-only management. The
  client's certificate-verified HTTPS, pre/post-NAT captures, nDPI results,
  stored flows and nftables block/unblock all passed. QMP shut down both test
  guests. This was a command-line comparison, separate from the app's native
  provider.
- The unchanged shaper declined the dedicated layout because the virtual
  LAN already had a root qdisc. In preserve-root mode, its verification path
  reported a JSON parse error. Rate enforcement and bandwidth remain
  unverified on this appliance.
