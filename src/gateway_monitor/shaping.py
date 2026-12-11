"""Explicit Linux shaping on a dedicated LAN with no existing traffic control."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import _valid_interface_name
from .identity import normalize_mac

_ROOT = "1d0:"
_DEFAULT = "1d0:ff"
_PARENT = "1d0:1"
_FAMILIES = ("ip", "ipv6")
_OWNER = "dcnmc-shaping-v1:"
_LIMIT = 32


class ShapingError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class DeviceRate:
    mac: str
    upload_mbps: int
    download_mbps: int
    priority: int | None = None


@dataclass(frozen=True, slots=True)
class ShapingPlan:
    lan: str
    ifb: str
    ceiling_mbps: int
    devices: tuple[DeviceRate, ...]
    download_ifb: str | None = None

    def redirects(self) -> tuple[tuple[str, str, str, str], ...]:
        rows = (("ingress", "upload", "src_mac", self.ifb),)
        if self.download_ifb is not None:
            rows += (("egress", "download", "dst_mac", self.download_ifb),)
        return rows

    def classes(self, direction: str) -> list[tuple[int, DeviceRate, int, int, int]]:
        """Return index, policy, committed rate, ceiling and HTB priority."""
        share = max(1, self.ceiling_mbps // (2 * len(self.devices) + 1))
        rows = []
        for index, device in enumerate(self.devices):
            cap = (
                device.download_mbps if direction == "download" else device.upload_mbps
            )
            if cap:
                priority = device.priority
                rows.append(
                    (
                        index,
                        device,
                        cap if priority is None else min(share, cap),
                        cap,
                        0 if priority is None else 7 - min(6, priority * 7 // 101),
                    )
                )
        return rows

    @classmethod
    def load(cls, path: Path) -> ShapingPlan:
        with path.open("rb") as file:
            data = tomllib.load(file)
        if set(data) != {"lan", "ifb", "ceiling_mbps", "device"}:
            raise ValueError("shaping plan requires lan, ifb, ceiling_mbps and device")
        lan, ifb = data["lan"], data["ifb"]
        if (
            not isinstance(lan, str)
            or not isinstance(ifb, str)
            or not _valid_interface_name(lan)
            or not _valid_interface_name(ifb)
            or lan in (ifb, "lo")
            or ifb == "lo"
        ):
            raise ValueError("shaping requires distinct valid LAN and IFB interfaces")
        ceiling = _rate(data["ceiling_mbps"])
        rows = data["device"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= _LIMIT:
            raise ValueError("shaping requires 1 through 32 device entries")
        devices = []
        for row in rows:
            if not isinstance(row, dict) or set(row) != {
                "mac",
                "upload_mbps",
                "download_mbps",
            }:
                raise ValueError(
                    "a shaping device requires mac, upload_mbps and download_mbps"
                )
            if not isinstance(row["mac"], str):
                raise ValueError("shaping MAC must be a string")
            devices.append(
                DeviceRate(
                    normalize_mac(row["mac"]),
                    _rate(row["upload_mbps"]),
                    _rate(row["download_mbps"]),
                )
            )
        if len({d.mac for d in devices}) != len(devices):
            raise ValueError("duplicate shaping MAC")
        if (
            max(
                sum(d.upload_mbps for d in devices),
                sum(d.download_mbps for d in devices),
            )
            >= ceiling
        ):
            raise ValueError("leave capacity in each direction for unshaped traffic")
        return cls(lan, ifb, ceiling, tuple(sorted(devices, key=lambda d: d.mac)))


def _rate(value) -> int:
    if type(value) is not int or not 1 <= value <= 10000:
        raise ValueError("shaping rates must be whole Mb/s between 1 and 10000")
    return value


class ShapingController:
    """Own explicitly created queues and IFBs, with kernel readback."""

    def __init__(self, plan: ShapingPlan) -> None:
        self.plan = plan

    @staticmethod
    def _run(binary: str, *args: str) -> str:
        try:
            result = subprocess.run(
                ["/usr/sbin/" + binary, *args],
                text=True,
                capture_output=True,
                check=False,
                timeout=5,
            )
        except subprocess.TimeoutExpired as exc:
            raise ShapingError(f"{binary} timed out") from exc
        if result.returncode:
            raise ShapingError(f"{binary} {' '.join(args)}: {result.stderr.strip()}")
        return result.stdout

    def _tc(self, *args):
        return self._run("tc", *args)

    def _ip(self, *args):
        return self._run("ip", *args)

    def _links(self):
        return {
            row["ifname"]: row
            for row in json.loads(self._ip("-details", "-json", "link", "show"))
        }

    def _marker(self, links):
        index = links[self.plan.lan]["ifindex"]
        fingerprint = hashlib.sha256(
            json.dumps(asdict(self.plan), sort_keys=True).encode()
        )
        return f"{_OWNER}{index}:{fingerprint.hexdigest()[:20]}"

    def retire(self) -> None:
        """Remove the verified plan or its orphan IFB after interface recreation."""
        links = self._links()
        lan = self.plan.lan
        if lan not in links:
            raise ShapingError("waiting for the LAN interface")
        actual_queues = self._qdiscs(lan)
        present = [
            target for _, _, _, target in self.plan.redirects() if target in links
        ]
        if not present and not any(row.get("handle") == _ROOT for row in actual_queues):
            return
        if not any(
            row["kind"] in {"clsact", "ingress"} or row.get("handle") == _ROOT
            for row in actual_queues
        ):
            # The interface's qdiscs are gone. Reclaim only the IFBs whose
            # marker matches this receipt and refers to a vanished ifindex.
            fingerprint = self._marker(links).split(":")[-1]
            indexes = {row["ifindex"] for row in links.values()}
            for target in present:
                row = links[target]
                fields = (row.get("ifalias") or "").split(":")
                if (
                    len(fields) != 3
                    or fields[0] + ":" != _OWNER
                    or not fields[1].isdecimal()
                    or int(fields[1]) in indexes
                    or fields[2] != fingerprint
                    or row.get("linkinfo", {}).get("info_kind") != "ifb"
                ):
                    raise ShapingError("cannot prove ownership of an orphan IFB")
            for target in present:
                self._ip("link", "del", "dev", target)
            return
        self.remove()

    def _class_id(self, index):
        return f"1d0:{index + 16:x}"

    def _qdiscs(self, device):
        return json.loads(self._tc("-j", "qdisc", "show", "dev", device))

    def _classes(self, device):
        raw = self._tc("-j", "-s", "-d", "class", "show", "dev", device)
        try:
            rows = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ShapingError(
                "Shaping requires structured tc class readback. Use an iproute2 "
                "build that supports tc -j class show."
            ) from exc
        if not isinstance(rows, list):
            raise ShapingError("Expected structured tc class readback as a JSON array.")
        return rows

    def _filters(self, device, hook):
        return [
            row
            for row in json.loads(
                self._tc("-j", "filter", "show", "dev", device, *hook)
            )
            if "options" in row
        ]

    def status(self):
        links = self._links()
        lan, ifb = self.plan.lan, self.plan.ifb
        down = self.plan.download_ifb or lan
        if lan not in links or any(
            target not in links
            or links[target].get("ifalias") != self._marker(links)
            or links[target].get("linkinfo", {}).get("info_kind") != "ifb"
            for _, _, _, target in self.plan.redirects()
        ):
            return {
                "verified": False,
                "error": "matching owned shaping interfaces not found",
            }
        if (
            down != lan
            and sum(row["kind"] == "clsact" for row in self._qdiscs(lan)) != 1
        ):
            return {"verified": False, "error": "LAN clsact queue unavailable"}
        records = {}
        for dev, direction in ((down, "download"), (ifb, "upload")):
            plan_classes = self.plan.classes(direction)
            mac_key = "dst_mac" if direction == "download" else "src_mac"
            rows = self._qdiscs(dev)
            roots = {(row["kind"], row["handle"]) for row in rows if row.get("root")}
            leaf_queues = {row.get("parent") for row in rows if row["kind"] == "bfifo"}
            expected_leaves = {
                _DEFAULT,
                *(self._class_id(i) for i, *_ in plan_classes),
            }
            clsact = sum(row["kind"] == "clsact" for row in rows)
            if (
                roots != {("htb", _ROOT)}
                or leaf_queues != expected_leaves
                or clsact != (dev == lan)
                or any(row["kind"] not in {"htb", "bfifo", "clsact"} for row in rows)
            ):
                return {"verified": False, "error": f"queue layout differs on {dev}"}
            rows = self._classes(dev)
            classes = {row["handle"]: row for row in rows}
            if set(classes) != expected_leaves | {_PARENT, _DEFAULT}:
                return {"verified": False, "error": f"class layout differs on {dev}"}
            expected = set()
            for index, rate, committed, cap, priority in plan_classes:
                class_id = self._class_id(index)
                row = classes[class_id]
                options = row.get("options", row)
                if (
                    options.get("rate") != committed * 125000
                    or options.get("ceil") != cap * 125000
                    or options.get("prio", 0) != priority
                ):
                    return {
                        "verified": False,
                        "error": f"rate differs on {dev}/{class_id}",
                    }
                for offset, family in enumerate(_FAMILIES):
                    expected.add((200 + 2 * index + offset, family, class_id, rate.mac))
                records.setdefault(rate.mac, {})[direction] = classes[class_id].get(
                    "stats", {}
                )
            filters = self._filters(dev, ("parent", _ROOT))
            actual = {
                (
                    row["pref"],
                    row["protocol"],
                    row["options"].get("classid"),
                    row["options"].get("keys", {}).get(mac_key),
                )
                for row in filters
                if row.get("kind") == "flower"
                and row.get("chain") == 0
                and not row["options"].get("actions")
                and set(row["options"].get("keys", {}))
                == {
                    "eth_type",
                    mac_key,
                }
            }
            if actual != expected or len(filters) != len(expected):
                return {
                    "verified": False,
                    "error": f"packet classification differs on {dev}",
                }
        for hook, direction, key, target in self.plan.redirects():
            if not self._verify_redirects(hook, direction, key, target):
                return {"verified": False, "error": f"LAN {hook} redirects differ"}
        if down == lan and self._filters(lan, ("egress",)):
            return {"verified": False, "error": "unexpected LAN egress filters"}
        return {"verified": True, "counters": records}

    def _verify_redirects(self, hook, direction, key, target):
        filters = self._filters(self.plan.lan, (hook,))
        actual = {}
        for row in filters:
            opts = row.get("options", {})
            actions = opts.get("actions", [])
            if (
                row.get("kind") != "flower"
                or row.get("chain") != 0
                or len(actions) != 1
                or actions[0].get("kind") != "mirred"
                or actions[0].get("mirred_action") != "redirect"
                or actions[0].get("direction") != "egress"
                or set(opts.get("keys", {})) != {key, "eth_type"}
            ):
                return False
            actual[row["pref"], row["protocol"]] = (
                opts.get("keys", {}).get(key),
                actions[0].get("to_dev"),
            )
        expected = {
            (200 + 2 * i + j, family): (rate.mac, target)
            for i, rate, *_ in self.plan.classes(direction)
            for j, family in enumerate(_FAMILIES)
        }
        return actual == expected and len(filters) == len(expected)

    def apply(self):
        plan = self.plan
        down = plan.download_ifb or plan.lan
        for direction in ("upload", "download"):
            classes = plan.classes(direction)
            if sum(row[2] for row in classes) >= plan.ceiling_mbps or any(
                row[3] > plan.ceiling_mbps for row in classes
            ):
                raise ShapingError("Rates exceed the configured link ceiling")
        links = self._links()
        if plan.lan not in links:
            raise ShapingError("configured LAN interface is absent")
        if any(target in links for _, _, _, target in plan.redirects()):
            status = self.status()
            if status["verified"]:
                return status
            raise ShapingError("the configured IFB name is already in use")
        lan_queues = self._qdiscs(plan.lan)
        if any(row["kind"] in {"clsact", "ingress"} for row in lan_queues):
            raise ShapingError("LAN already has ingress or egress filters.")
        if down == plan.lan and any(row["kind"] != "noqueue" for row in lan_queues):
            raise ShapingError("LAN already has traffic control. No changes applied.")
        self._classes(plan.lan)
        cleanup = []
        try:
            for _, _, _, target in plan.redirects():
                self._ip("link", "add", target, "type", "ifb")
                cleanup.append(("ip", "link", "del", "dev", target))
                self._ip(
                    "link", "set", "dev", target, "alias", self._marker(links), "up"
                )
            for dev, key in ((down, "dst_mac"), (plan.ifb, "src_mac")):
                self._tc(
                    "qdisc",
                    "add",
                    "dev",
                    dev,
                    "root",
                    "handle",
                    _ROOT,
                    "htb",
                    "default",
                    "ff",
                )
                if dev == plan.lan:
                    cleanup.append(
                        ("tc", "qdisc", "del", "dev", dev, "root", "handle", _ROOT)
                    )
                self._install_classes(dev, key)
            self._tc("qdisc", "add", "dev", plan.lan, "clsact")
            cleanup.append(("tc", "qdisc", "del", "dev", plan.lan, "clsact"))
            for hook, direction, key, target in plan.redirects():
                for i, rate, *_ in plan.classes(direction):
                    for j, family in enumerate(_FAMILIES):
                        self._tc(
                            "filter",
                            "add",
                            "dev",
                            plan.lan,
                            hook,
                            "protocol",
                            family,
                            "prio",
                            str(200 + 2 * i + j),
                            "flower",
                            key,
                            rate.mac,
                            "action",
                            "mirred",
                            "egress",
                            "redirect",
                            "dev",
                            target,
                        )
            result = self.status()
            if not result["verified"]:
                raise ShapingError(result["error"])
            return result
        except (ShapingError, OSError, ValueError, KeyError) as exc:
            failures = []
            for binary, *args in reversed(cleanup):
                try:
                    self._run(binary, *args)
                except (ShapingError, OSError) as failure:
                    failures.append(str(failure))
            if failures:
                raise ShapingError(
                    f"{exc}. Cleanup failed: {' | '.join(failures)}"
                ) from exc
            raise

    def _install_classes(self, dev, key):
        ceiling = f"{self.plan.ceiling_mbps}mbit"
        classes = self.plan.classes("download" if key == "dst_mac" else "upload")
        selected = sum(row[2] for row in classes)
        self._tc(
            "class",
            "add",
            "dev",
            dev,
            "parent",
            _ROOT,
            "classid",
            _PARENT,
            "htb",
            "rate",
            ceiling,
        )
        self._tc(
            "class",
            "add",
            "dev",
            dev,
            "parent",
            _PARENT,
            "classid",
            _DEFAULT,
            "htb",
            "rate",
            f"{self.plan.ceiling_mbps - selected}mbit",
            "ceil",
            ceiling,
        )
        self._tc(
            "qdisc", "add", "dev", dev, "parent", _DEFAULT, "bfifo", "limit", "131072"
        )
        for i, rate, committed, cap, priority in classes:
            cid = self._class_id(i)
            self._tc(
                "class",
                "add",
                "dev",
                dev,
                "parent",
                _PARENT,
                "classid",
                cid,
                "htb",
                "rate",
                f"{committed}mbit",
                "ceil",
                f"{cap}mbit",
                "prio",
                str(priority),
                "burst",
                "64kb",
                "cburst",
                "64kb",
            )
            self._tc(
                "qdisc", "add", "dev", dev, "parent", cid, "bfifo", "limit", "524288"
            )
            for j, family in enumerate(_FAMILIES):
                self._tc(
                    "filter",
                    "add",
                    "dev",
                    dev,
                    "parent",
                    _ROOT,
                    "protocol",
                    family,
                    "prio",
                    str(200 + 2 * i + j),
                    "flower",
                    key,
                    rate.mac,
                    "classid",
                    cid,
                )

    def remove(self):
        status = self.status()
        if not status["verified"]:
            raise ShapingError(
                "refusing to remove shaping without a matching kernel layout"
            )
        self._tc("qdisc", "del", "dev", self.plan.lan, "clsact")
        if self.plan.download_ifb is None:
            self._tc("qdisc", "del", "dev", self.plan.lan, "root", "handle", _ROOT)
        for _, _, _, target in self.plan.redirects():
            self._ip("link", "del", "dev", target)
