# v1.1.0 physical identity acceptance

The v1.1 device-identity milestone passed its required privileged physical
acceptance on the real Ubuntu gateway. This record intentionally keeps
physical-device evidence to the minimum useful for the release claim. No
acceptance timestamp or unprovided command output is inferred.

Evidence label: **privileged Linux gateway validation**.

| Area | Result |
|---|---|
| Deployment and migration | PASS — v1.1 deployed successfully. The additive SQLite migration created `identity_schema`, `devices`, `device_macs`, `device_addresses`, `device_hostnames`, `blocked_logical_devices`, and `blocked_logical_destinations` while preserving legacy `blocked_devices` and `blocked_destinations`. |
| Constrained service | PASS — `dcnmc.service` ran under its configured DynamicUser/systemd constraints with live packet capture operating normally. |
| Health and integrations | PASS — `/healthz` reported healthy DHCP and enforcement, synchronized policy, and no DHCP, enforcement, or fatal error. The service read `/var/lib/misc/dnsmasq.leases`. |
| Identity across DHCP changes | PASS — one test handset with an unchanged observed private MAC moved through `10.0.10.140 -> 10.0.10.141 -> 10.0.10.142` and remained one logical device. The UI showed the newest address as current and earlier addresses as historical evidence. |
| Flow evidence | PASS — flows retained the client IP actually observed at flow time. |
| Logical enforcement | PASS — a logical device block followed the handset to its new current DHCP address in nftables. Internet access remained blocked after the transition, and unblocking restored connectivity. |
| Persistence | PASS — identity/address history and normal operation survived the required restart validation. |
| Cleanup | PASS — the temporary forced DHCP reservation was removed and normal dynamic DHCP operation was restored. |

The observed health fields were:

```text
ok=true
dhcp_enabled=true
dhcp_error=null
enforcement_available=true
enforcement_error=null
enforcement_synchronized=true
fatal_error=null
```

This acceptance does not add claims about packet counts, nftables handles,
artifact hashes, timestamps, or physical tests beyond the results above. The
repeatable procedure remains in [`validation.md`](validation.md).
