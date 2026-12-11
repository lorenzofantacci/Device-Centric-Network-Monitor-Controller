"""Local evidence for device identification. No remote OUI service or bundled data."""

from __future__ import annotations

import subprocess
from functools import lru_cache

from .identity import normalize_mac


@lru_cache(maxsize=256)
def _vendor(prefix: str) -> str | None:
    try:
        result = subprocess.run(
            ["/usr/bin/systemd-hwdb", "query", "OUI:" + prefix],
            text=True,
            capture_output=True,
            timeout=1,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            if line.startswith("ID_OUI_FROM_DATABASE="):
                return line.split("=", 1)[1][:128]
    return None


def vendor_for_mac(mac: str | None) -> str | None:
    try:
        normalized = normalize_mac(mac or "")
    except ValueError:
        return None
    if int(normalized[:2], 16) & 2:
        return None
    return _vendor(normalized.replace(":", "")[:6].upper())


def fingerprint(mac, hostnames, destinations, protocols):
    vendor = vendor_for_mac(mac)
    evidence = []
    if vendor:
        evidence.append(("LAN MAC allocation", vendor))
    if hostnames:
        evidence.append(("DHCP hostnames", ", ".join(hostnames[:4])))
    names = sorted({entry.dns_name for entry in destinations if entry.dns_name})
    if names:
        evidence.append(("Observed DNS names", ", ".join(names[:6])))
    if protocols:
        evidence.append(("Observed transport", ", ".join(sorted(protocols))))
    if (
        vendor
        and "D-Link" in vendor
        and any(h.upper().startswith("COVR-") for h in hostnames)
    ):
        return {
            "inference": "D-Link COVR network equipment",
            "confidence": "moderate",
            "evidence": evidence,
            "vendor": vendor,
        }
    return {
        "inference": "Device type undetermined",
        "confidence": "insufficient",
        "evidence": evidence,
        "vendor": vendor,
    }
