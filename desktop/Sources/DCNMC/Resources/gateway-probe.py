"""Read-only diagnostics for a saved AP address, AP MAC and optional client IP."""

import concurrent.futures
import ipaddress
import json
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path


def run(*args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=4)
        return p.stdout.strip() if p.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def read_json(*args):
    return json.loads(run(*args) or "[]")


def usb_interface(row):
    name = row.get("ifname", "")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
        return {}
    path = Path("/sys/class/net", name, "device").resolve()
    for parent in (path, *path.parents):
        try:
            vendor = (parent / "idVendor").read_text().strip()
            product = (parent / "idProduct").read_text().strip()

            def read(attribute):
                return (
                    (parent / attribute).read_text().strip()
                    if (parent / attribute).exists()
                    else ""
                )

            return {
                "usbID": vendor + ":" + product,
                "usbName": read("product"),
                "serial": read("serial"),
            }
        except OSError:
            continue
    return {}


def interface(name, addresses, links):
    row = next((x for x in links if x["ifname"] == name), {})
    addr = next((x for x in addresses if x["ifname"] == name), {})
    return {
        "name": name,
        "present": bool(row),
        "carrier": "LOWER_UP" in row.get("flags", []),
        "mac": row.get("address", ""),
        "address": next(
            (x["local"] for x in addr.get("addr_info", []) if x["family"] == "inet"), ""
        ),
        **usb_interface(row),
    }


def http_probe(url, source=""):
    interface_arg = ("--interface", source) if source else ()
    return run(
        "/usr/bin/curl",
        "--noproxy",
        "*",
        "--max-time",
        "3",
        "-sS",
        *interface_arg,
        "-o",
        "/dev/null",
        "-w",
        "%{http_code} %{redirect_url}",
        url,
    )


def valid_mac(value):
    return bool(re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value))


def parse_leases(text):
    leases = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or not valid_mac(fields[1].lower()):
            continue
        try:
            expiry = int(fields[0])
            address = str(ipaddress.IPv4Address(fields[2]))
        except ValueError:
            continue
        leases.append(
            dict(expires=expiry, mac=fields[1].lower(), address=address, name=fields[3])
        )
    return leases


def active_lease(lease, now):
    return lease["expires"] == 0 or lease["expires"] > now


def host_on_lan(address, network, gateway):
    try:
        subnet = ipaddress.IPv4Network(network)
        ip = ipaddress.IPv4Address(address)
        return (
            ip in subnet
            and ip not in (subnet.network_address, subnet.broadcast_address)
            and address != gateway
        )
    except ValueError:
        return False


def select_access_point(saved, mac, leases, neighbours, network, gateway, now):
    def in_lan(ip):
        return host_on_lan(ip, network, gateway)

    saved = saved if in_lan(saved) else ""
    active = [
        row for row in leases if active_lease(row, now) and in_lan(row["address"])
    ]
    known = [
        row
        for row in leases
        if row["name"].lower().startswith("covr-")
        and (not saved or row["address"] == saved)
    ]
    if not valid_mac(mac):
        candidates = {row["mac"] for row in known if active_lease(row, now)}
        mac = candidates.pop() if len(candidates) == 1 else ""
    evidence = {
        row["dst"]: row.get("lladdr", "").lower()
        for row in neighbours
        if in_lan(row.get("dst", ""))
        and valid_mac(row.get("lladdr", "").lower())
        and not set(row.get("state", ())) & {"FAILED", "INCOMPLETE"}
    }
    named = next(
        (
            row["name"]
            for row in leases
            if mac and row["mac"] == mac and row["name"] != "*"
        ),
        "Access point",
    )
    candidates = []
    if mac:
        candidates.extend(
            (row["dst"], "LAN neighbour")
            for row in neighbours
            if "REACHABLE" in row.get("state", ())
            and evidence.get(row.get("dst")) == mac
        )
        candidates.extend(
            (row["address"], "DHCP lease")
            for row in sorted(active, key=lambda lease: -lease["expires"])
            if row["mac"] == mac
        )
        candidates.extend(
            (ip, "LAN neighbour")
            for ip, observed in evidence.items()
            if observed == mac
        )
    if saved:
        candidates.append((saved, "Saved address"))
    if not candidates:
        return {}
    for address, source in candidates:
        actual = evidence.get(address, "")
        if not actual or not mac or actual == mac:
            return dict(
                ip=address,
                name=named,
                expectedMAC=mac,
                source=source,
                identityConflict=False,
            )
    return dict(
        ip=candidates[0][0],
        name=named,
        expectedMAC=mac,
        source=candidates[0][1],
        identityConflict=True,
    )


def client_evidence(ip, leases, devices, now):
    lease = next(
        (row for row in leases if row["address"] == ip and active_lease(row, now)), None
    )
    device = next(
        (
            row
            for row in devices
            if lease and row.get("ip") == ip and row.get("mac") == lease["mac"]
        ),
        {},
    )
    return dict(
        ip=ip,
        mac=lease["mac"] if lease else None,
        deviceID=device.get("id"),
        bidirectional=device.get("upload", 0) > 0 and device.get("download", 0) > 0,
    )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get_local_json(port, path):
    try:
        client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()
        )
        try:
            response = client.open(f"http://127.0.0.1:{port}{path}", timeout=2)
        except urllib.error.HTTPError as exc:
            if exc.code != 503:
                return {}
            response = exc
        with response:
            return json.load(response)
    except (OSError, ValueError):
        return {}


def main():
    service = run(
        "/usr/bin/systemctl", "show", "dcnmc.service", "-p", "ExecStart", "--value"
    )
    config_path = re.search(r"--config\s+(/[^\s;]+)", service)
    config = {}
    if config_path:
        path = config_path[1]
        config_text = run("/usr/bin/cat", "--", path) or run(
            "/usr/bin/sudo", "-n", "/usr/bin/cat", "--", path
        )
        try:
            config = tomllib.loads(config_text)
        except (ValueError, TypeError):
            pass
    defaults = read_json("/usr/sbin/ip", "-j", "-4", "route", "show", "default")
    route = min(defaults, key=lambda x: x.get("metric", 0), default={})
    links = read_json("/usr/sbin/ip", "-j", "link", "show")
    addresses = read_json("/usr/sbin/ip", "-j", "-4", "addr", "show")
    lan = interface(
        config.get("monitor", {}).get("lan_interface", ""), addresses, links
    )
    wan = interface(route.get("dev", ""), addresses, links)
    usb_adapters = [
        interface(row["ifname"], addresses, links)
        for row in links
        if row.get("link_type") == "ether"
    ]
    leases = []
    if lease_file := config.get("dhcp", {}).get("lease_file"):
        lines = run("/usr/bin/cat", "--", lease_file) or run(
            "/usr/bin/sudo", "-n", "/usr/bin/cat", "--", lease_file
        )
        leases = parse_leases(lines)
    saved, expected_mac, wifi_client = (sys.argv[1:] + ["-"] * 3)[:3]
    network = config.get("monitor", {}).get("internal_network", "0.0.0.0/32")
    now = time.time()
    lan_neighbours = (
        read_json("/usr/sbin/ip", "-j", "-4", "neigh", "show", "dev", lan["name"])
        if lan["name"]
        else []
    )
    ap = select_access_point(
        saved, expected_mac, leases, lan_neighbours, network, lan["address"], now
    )
    port = config.get("web", {}).get("port", 0)
    if config.get("web", {}).get("host") != "127.0.0.1" or not isinstance(port, int):
        port = 0
    rules = read_json("/usr/bin/sudo", "-n", "/usr/sbin/nft", "-j", "list", "ruleset")
    wan_masquerade = False
    nat_packets = None
    for item in rules.get("nftables", []) if isinstance(rules, dict) else []:
        rule = item.get("rule", {})
        expressions = rule.get("expr", [])
        if (
            rule.get("family") in {"ip", "inet"}
            and any("masquerade" in expr for expr in expressions)
            and any(
                expr.get("match", {}).get("left", {}).get("meta", {}).get("key")
                == "oifname"
                and expr["match"].get("op") == "=="
                and expr["match"].get("right") == wan["name"]
                for expr in expressions
            )
        ):
            wan_masquerade = True
            for expression in expressions:
                counter = expression.get("counter", {}).get("packets")
                if isinstance(counter, int):
                    nat_packets = (nat_packets or 0) + counter
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        https = pool.submit(
            http_probe, "https://connectivitycheck.gstatic.com/generate_204"
        )
        http = pool.submit(
            http_probe, "http://connectivitycheck.gstatic.com/generate_204"
        )
        dns = (
            pool.submit(
                run,
                "/usr/bin/dig",
                "+time=2",
                "+tries=1",
                "+short",
                "@" + lan["address"],
                "example.com",
                "A",
            )
            if lan["address"]
            else None
        )
        ap_http = (
            pool.submit(http_probe, "http://" + ap["ip"], lan["address"])
            if ap and lan["address"] and not ap["identityConflict"]
            else None
        )
        if ap_http:
            ap["http"] = ap_http.result().partition(" ")[0]
            neighbours = read_json(
                "/usr/sbin/ip", "-j", "neigh", "show", ap["ip"], "dev", lan["name"]
            )
            neighbour = neighbours[0] if neighbours else {}
            ap["mac"] = neighbour.get("lladdr", "").lower()
            ap["neighbourState"] = ", ".join(neighbour.get("state", []))
            ap["identityConflict"] = bool(
                ap["expectedMAC"] and ap["mac"] and ap["expectedMAC"] != ap["mac"]
            )
            if not ap["http"] and ap["expectedMAC"] and not ap["identityConflict"]:
                ap["ethernetSeen"] = bool(
                    run(
                        "/usr/bin/sudo",
                        "-n",
                        "/usr/bin/timeout",
                        "2.5",
                        "/usr/bin/tcpdump",
                        "-qnep",
                        "-Q",
                        "in",
                        "-c",
                        "1",
                        "-s",
                        "64",
                        "-i",
                        lan["name"],
                        "ether",
                        "src",
                        ap["expectedMAC"],
                    )
                )
        http_code, _, location = http.result().partition(" ")
        portal = http_code in {"301", "302", "303", "307", "308"} and bool(location)
        flags = {
            "https": https.result().partition(" ")[0] == "204",
            "portal": portal,
            "ask4Portal": portal
            and bool(
                re.search(r"^https?://(?:[^./]+\.)*ask4\.com(?=[:/]|$)", location, re.I)
            ),
            "dns": bool(dns and dns.result()),
            "dhcp": run("/usr/bin/systemctl", "is-active", "dnsmasq.service")
            == "active",
            "forwarding": run("/usr/sbin/sysctl", "-n", "net.ipv4.ip_forward") == "1",
            "wanMasquerade": wan_masquerade,
            "natReadable": bool(rules),
            "recording": run(
                "/usr/bin/systemctl", "is-active", "dcnmc-diagnostics.service"
            )
            == "active",
            "service": run("/usr/bin/systemctl", "is-active", "dcnmc.service")
            == "active",
        }
    health = get_local_json(port, "/healthz") if 1 <= port <= 65535 else {}
    wifi = None
    if host_on_lan(wifi_client, network, lan["address"]) and wifi_client != ap.get(
        "ip"
    ):
        live = (
            get_local_json(port, "/api/live")
            if 1 <= port <= 65535 and health.get("capture_state") == "healthy"
            else {}
        )
        wifi = client_evidence(wifi_client, leases, live.get("devices", []), now)
    print(
        json.dumps(
            {
                "hostname": run("/usr/bin/hostname"),
                "port": port,
                "macs": [x["address"] for x in links if x.get("address")],
                "addresses": [
                    a["local"]
                    for x in addresses
                    for a in x.get("addr_info", [])
                    if a["family"] == "inet" and a["scope"] == "global"
                ],
                "wan": wan,
                "lan": lan,
                "usbAdapters": [row for row in usb_adapters if "usbID" in row],
                "upstream": route.get("gateway", ""),
                "ap": ap or None,
                "flags": flags,
                "activeLeases": sum(active_lease(row, now) for row in leases),
                "natPackets": nat_packets,
                "wifi": wifi,
                "health": health or None,
            },
            separators=(",", ":"),
        )
    )


if __name__ == "__main__":
    main()
