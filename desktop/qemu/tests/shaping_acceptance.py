"""Privileged Linux acceptance test. Run inside a disposable QEMU guest."""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from gateway_monitor.operator_policy import OperatorStore
from gateway_monitor.operator_runtime import OperatorRuntime
from gateway_monitor.shaping import DeviceRate, ShapingController, ShapingError, ShapingPlan

CLIENTS = ("qa-client1", "qa-client2")
SERVER = "qa-upstream"
DEVICES = ("02:dc:4e:77:00:01", "02:dc:4e:77:00:02")
LAN = "qa-lan"
UPSTREAM = "qa-wan"


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    result.check_returncode()
    return result.stdout


def net(ns, *args):
    return run("ip", "netns", "exec", ns, *args)


def peer(ns, link, remote, mac):
    run("ip", "link", "add", link, "type", "veth", "peer", "name", remote)
    run("ip", "link", "set", remote, "netns", ns)
    net(ns, "ip", "link", "set", remote, "address", mac, "up")
    run("ip", "link", "set", link, "up")


def network():
    # The caller unshares the host namespace before launching this script.
    for ns in (*CLIENTS, SERVER):
        run("ip", "netns", "add", ns)
        net(ns, "ip", "link", "set", "lo", "up")
    run("ip", "link", "add", LAN, "type", "bridge")
    run("ip", "link", "set", LAN, "up")
    run("ip", "address", "add", "172.29.88.1/24", "dev", LAN)
    run("ip", "-6", "address", "add", "fd29:88::1/64", "dev", LAN, "nodad")
    for index, (ns, mac) in enumerate(zip(CLIENTS, DEVICES), start=11):
        link = f"qa-link{index}"
        peer(ns, link, "eth0", mac)
        run("ip", "link", "set", link, "master", LAN)
        net(ns, "ip", "address", "add", f"172.29.88.{index}/24", "dev", "eth0")
        net(ns, "ip", "-6", "address", "add", f"fd29:88::{index}/64", "dev", "eth0", "nodad")
        net(ns, "ip", "route", "add", "default", "via", "172.29.88.1")
        net(ns, "ip", "-6", "route", "add", "default", "via", "fd29:88::1")
    peer(SERVER, UPSTREAM, "eth0", "02:dc:4e:77:00:ff")
    run("ip", "address", "add", "172.29.89.1/24", "dev", UPSTREAM)
    run("ip", "-6", "address", "add", "fd29:89::1/64", "dev", UPSTREAM, "nodad")
    net(SERVER, "ip", "address", "add", "172.29.89.2/24", "dev", "eth0")
    net(SERVER, "ip", "-6", "address", "add", "fd29:89::2/64", "dev", "eth0", "nodad")
    net(SERVER, "ip", "route", "add", "default", "via", "172.29.89.1")
    net(SERVER, "ip", "-6", "route", "add", "default", "via", "fd29:89::1")
    run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    run("tc", "qdisc", "replace", "dev", LAN, "root", "handle", "88:", "fq_codel")


def stream(client, version, download=False, port=5201):
    endpoint = "172.29.89.2" if version == "-4" else "fd29:89::2"
    with subprocess.Popen(
        ("ip", "netns", "exec", SERVER, "iperf3", "-s", "-1", "-p", str(port)),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as server:
        try:
            time.sleep(0.3)
            args = ["iperf3", version, "-c", endpoint, "-u", "-b", "30M", "-t", "6",
                    "-l", "1200", "-p", str(port), "-J"]
            if download:
                args.append("-R")
            report = json.loads(net(client, *args))
            assert "error" not in report, report.get("error")
            return report["end"]["sum_received"]["bits_per_second"] / 1e6
        finally:
            if server.poll() is None:
                server.terminate()


def check():
    network()
    queues = lambda: json.loads(run("tc", "-j", "qdisc", "show", "dev", LAN))
    original = queues()
    rate = (DeviceRate(DEVICES[0], 5, 8),)
    try:
        ShapingController(ShapingPlan(LAN, "qa-ifb-up", 100, rate)).apply()
    except ShapingError as error:
        assert "already has traffic control" in str(error), error
    else:
        raise AssertionError("Dedicated shaping replaced an existing queue.")
    assert queues() == original, queues()
    print("Dedicated layout preserved the existing fq_codel root", flush=True)
    source = SimpleNamespace(interface=LAN)
    with tempfile.TemporaryDirectory() as temp:
        database = Path(temp) / "state.db"
        store = OperatorStore(database)
        operator = OperatorRuntime(store, None, None, source)
        try:
            applied = operator._reconcile_shaper(100, rate, True)
            assert applied["verified"], applied
            for version in ("-4", "-6"):
                for reverse, target in ((False, 5), (True, 8)):
                    measured = stream(CLIENTS[0], version, reverse)
                    direction = "download" if reverse else "upload"
                    print(f"{version} {direction}: {measured:.3f} Mb/s at {target} Mb/s", flush=True)
                    assert 0.70 * target <= measured <= 1.06 * target, (version, direction, measured)
            store.close()
            store = OperatorStore(database)
            operator = OperatorRuntime(store, None, None, source)
            readback = operator._reconcile_shaper(100, rate, True)
            assert readback["verified"], readback
            print("Kernel counters after reopening the persisted receipt:", readback["counters"], flush=True)
            for stats in readback["counters"][DEVICES[0]].values():
                assert stats["packets"] > 0 and stats["bytes"] > 0, stats
            # Emulate loss of the owned traffic-control state before reconciliation.
            ShapingController(ShapingPlan(LAN, "dcnmcifb0", 100, rate, "dcnmcifb1")).remove()
            assert operator._reconcile_shaper(100, rate, True)["verified"]
            print("Reapplied the persisted policy after loss of owned kernel state", flush=True)
            priorities = (DeviceRate(DEVICES[0], 10, 0, 95), DeviceRate(DEVICES[1], 10, 0, 5))
            assert operator._reconcile_shaper(12, priorities, True)["verified"]
            with ThreadPoolExecutor(max_workers=2) as pool:
                high = pool.submit(stream, CLIENTS[0], "-4", False, 5201)
                low = pool.submit(stream, CLIENTS[1], "-4", False, 5202)
                rates = high.result(), low.result()
            print(f"Priority test: high {rates[0]:.3f}, low {rates[1]:.3f} Mb/s", flush=True)
            assert rates[0] > rates[1] + 0.5, rates
        finally:
            operator._reconcile_shaper(100, (), True)
            store.close()
    assert queues() == original, queues()
    print("Original root queue restored with no owned redirects", flush=True)


if __name__ == "__main__":
    try:
        check()
    finally:
        for namespace in (*CLIENTS, SERVER):
            subprocess.run(("ip", "netns", "del", namespace), capture_output=True)
