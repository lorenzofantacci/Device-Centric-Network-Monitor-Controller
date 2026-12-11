# DCNMC for macOS

DCNMC uses the existing Ubuntu gateway and its Flask interface. The native
workspace owns the window, menu bar item, gateway lifecycle, connections and
diagnostics. Network, Traffic, device observations and Policies use the shared
frontend and the gateway database. A separate WebKit data store serves router
administration with a single-origin navigation policy and no native bridge.

## Build and install

Use macOS 14 or newer with Apple Command Line Tools providing Swift 5.9 or
newer. The Mac needs VMware Fusion, the existing Ubuntu VM, and OpenSSH. On
Ubuntu, the diagnostics probe uses Python 3.11+, iproute2, curl and dig. The
DCNMC web listener must bind explicitly to IPv4 loopback. Read access to its
configuration and the nftables ruleset depends on the Ubuntu account's
existing permissions. Service and shutdown actions use the guest account's
existing noninteractive sudo permissions.

From the development checkout:

```sh
swift run --package-path desktop --scratch-path /tmp/dcnmc-swift DesktopCoreTests
desktop/build-app.sh
codesign --verify --strict desktop/build/DCNMC.app
```

Quit DCNMC before upgrading. Run `desktop/build-app.sh
/Applications/DCNMC.app` with a writable Applications folder, or move the built
app there in Finder. A replacement retains the previous bundle as a sibling.
The build uses local ad hoc signing by default. Set `DCNMC_SIGN_IDENTITY` to a
codesigning identity already installed in Keychain when building a signed copy.
macOS tracks Local Network permission by code identity. An Apple-issued
identity makes this more reliable across upgrades. The local build has no
Developer ID signature or notarisation.

## First launch

1. Open DCNMC from Applications. If macOS asks for Local Network access, allow
   access for DCNMC so it can reach its VMware guest. If the connection screen
   reports a permission block, use **Request Local Network access**, then
   **Open Local Network Settings** if needed. Enable **DCNMC** under Privacy &
   Security → Local Network and select **Retry connection**. The first-use
   prompt and its persistence depend on macOS and the signing identity.
2. With the gateway running, DCNMC can identify a single existing gateway SSH
   alias and match the guest's virtual MAC to a VMX. If discovery is ambiguous,
   use Settings to choose the existing VM and enter its SSH alias. Configure
   the alias and verify the guest key using the normal OpenSSH workflow.
3. Open Connections. The role and carrier evidence come from Ubuntu's current
   default route, monitor configuration, interfaces and USB metadata. Compare
   the cable path, vendor/product and serial. If an adapter is missing, open
   the gateway console and choose **Virtual Machine → USB & Bluetooth →
   Connect [device]**, then select **Verify Ethernet attachment**. Ubuntu USB
   evidence still confirms attachment when the host registry lacks a match.
   **Connections** separates the gateway’s own HTTPS test, NAT counter hits,
   capture status, access point management and client verification. To verify
   a Wi-Fi client, connect it to the selected SSID, open an HTTPS site and run
   **Check client** with its Wi-Fi IPv4 address. Confirm success while DCNMC
   shows an unexpired Ubuntu lease, the matching device and bidirectional
   traffic. The timed result expires after one hour or when the address/MAC
   pairing can no longer be corroborated.
4. For router administration, confirm the discovered LAN address. Enter the
   address explicitly for another brand or when the device has no useful DHCP
   hostname. Save the SSID and bridge mode in Settings after verifying them.
   Once the AP’s MAC is verified, DCNMC follows that identity through DHCP and
   LAN neighbours. It blocks management when a different MAC occupies the
   chosen IP. An unanswered AP management probe appears in Findings if it
   persists across checks.
   Use the isolated router view to edit wireless settings. Authentication and
   firmware-specific controls belong to the router.

DCNMC creates its own OpenSSH session and loopback forward using a private
control socket. It verifies the gateway host key and API before opening the
dashboard. A dropped session is recreated on the next status check. Existing
development tunnels play no role in startup. SSH host keys and router
passwords are managed by their respective services. The HTTP and HTTPS connectivity
probes detect an HTTP redirect combined with a failed HTTPS probe as a
possible captive portal. ASK4 authorization is managed by ASK4.

## Operation and recovery

Close the window or quit the application to leave Ubuntu routing and the
recorder running. The menu bar can keep checking status while the window is
closed. Disconnect Interface releases the desktop connection. Stop and Restart
Monitoring affect capture and monitoring-owned enforcement. Shut Down Gateway
stops DHCP, DNS and Internet access for attached clients. These guest actions
are explicit and show confirmation.

For a closed or suspended gateway with auto-start enabled, DCNMC requests
`vmrun -T fusion start <gateway.vmx> nogui`. It checks for the selected VM
before starting it. If you open the console for USB or troubleshooting,
enable **VMware Fusion → Settings → General → Confirm before closing**.
Close the gateway window and select **Run in Background**, then close the
Virtual Machine Library. On the installed Fusion build, **Quit VMware Fusion**
offers Suspend or Power Off while the gateway is running. Cancel that prompt.

Fusion supports saved USB auto-connect associations, but the installed
`vmrun` provides no USB attach command. Changing VMX USB rules needs an
approved maintenance window. The physical gateway retains its existing VMX
and USB association settings.

## Cold-start acceptance and rollback

1. Schedule an interruption with the operator. Record the configured gateway
   VMX path, the pinned SSH alias, and the USB vendor/product and serial shown
   in Connections. Back up the Ubuntu database using SQLite’s backup API,
   along with the current gateway configuration and its DCNMC package. For
   any VMX change, shut down the gateway gracefully and copy the VMX before
   editing it. Keep the existing VM package, disks and MAC addresses.
2. If enabling USB startup attachment during the approved power-off window,
   use only the two verified device identities and the vendor-documented
   `usb.autoConnect.deviceN` entries. Check the VMX for existing entries and
   the host for same-model devices before applying. Roll back the changed
   VMX from the backup while VMware and the guest are idle if attachment
   fails. [Broadcom’s auto-connect procedure](https://knowledge.broadcom.com/external/article/343950/automatically-connecting-usb-devices-at.html)
3. After restarting macOS, unlock the Mac and launch DCNMC. The app should
   show the selected VM starting without a console, then verify SSH using
   the pinned key, create its own tunnel and display the canvas. Client A
   and Client B should remain stopped. If the expected SSH address has
   moved, verify the management address of the selected VM in Fusion before
   updating the configured SSH profile. Resolve any Local Network permission
   prompt through macOS.
4. Check both adapter cards for the saved serial, Ubuntu attachment, carrier
   and IPv4 configuration. If Fusion did not attach an adapter, use the
   exact device name in the connection wizard’s console fallback. Close the
   console with **Run in Background**. Run the Wi-Fi client check and verify
   traffic in the canvas. Access point admin failures can persist while
   forwarding works. Record the two results separately.
5. If the app fails to establish a management session, leave a working
   gateway running. Use the connection error to check permissions, the pinned
   SSH profile, and the gateway service. Roll back the Mac app by quitting
   it and restoring the saved application bundle. Restore gateway configuration
   or a database backup only if a corresponding change failed.

For a failed connection, inspect Connections, the gateway alias and
System Settings → Privacy & Security → Local Network. If Fusion cannot find
USB hardware, use its USB attachment menu and recheck. To inspect desktop
logs, open Console and filter by subsystem `org.dcnmc.desktop`. The app
retains one last-known connection status in
`~/Library/Application Support/DCNMC/last-check.json`. Device history and
capture loss data remain on Ubuntu.

To uninstall, quit DCNMC and move its app bundle to the Trash. Optionally
remove the DCNMC Application Support folder and its macOS preferences. This
does not require deleting the VM, changing its SSH keys or touching the
Ubuntu database. For rollback, quit DCNMC and move the saved app bundle back.

## Architecture and Windows

The implementation uses AppKit/SwiftUI with system WKWebView. Tauri also
supports system WebViews on macOS and Windows, but would introduce a Rust
toolchain and a JavaScript-to-host boundary for the native UI. Electron
would provide a consistent browser runtime with a bundled Chromium
distribution. The native shell on this Mac leaves the Flask application
and gateway protocol behind a narrow transport and keeps host commands out
of webpage JavaScript.

The VM lifecycle, host inventory, OpenSSH transport and web frontend have
separate responsibilities. A Windows shell can reuse the Flask templates
and APIs in WebView2 and implement Workstation lifecycle, USB enumeration
and OS credential integration separately. The Apple Silicon VM uses Ubuntu
ARM64. Prepare an independent x86-64 Ubuntu appliance for the ASUS TUF and
rebuild native nDPI for that architecture. Move configuration and SQLite via
a consistent backup, remap interface roles/MAC associations, and validate
routing, capture and enforcement on the new appliance before making it the
physical gateway.
