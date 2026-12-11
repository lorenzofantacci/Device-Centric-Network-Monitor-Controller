"""Rules for routed IPv6 on a LAN with Ethernet addresses visible to nftables."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv6Address

from .identity import normalize_mac

TABLE = "dcnmc_ipv6"
OWNER = "managed-by-dcnmc-v1"
MAC_SET = "blocked_ipv6_macs"
PAIR_SET = "blocked_ipv6_pairs"
COUNTER = {"counter": None}


def valid_mark(mark: object) -> bool:
    return type(mark) is int and 1 <= mark <= 1 << 31 and mark & (mark - 1) == 0


def _compare(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


def _meta(key):
    return {"meta": {"key": key}}


def _payload(protocol, field):
    return {"payload": {"protocol": protocol, "field": field}}


@dataclass(frozen=True, slots=True)
class IPv6Rules:
    lan: str
    macs: tuple[str, ...]
    pairs: tuple[tuple[str, str], ...]
    mark: int | None

    def sets(self):
        if self.macs:
            yield MAC_SET, "ether_addr", self.macs
        if self.pairs:
            yield PAIR_SET, "ether_addr . ipv6_addr", self.pairs

    def _actions(self, inbound):
        mac = "daddr" if inbound else "saddr"
        addr = "saddr" if inbound else "daddr"
        if self.macs:
            yield MAC_SET, f"ether {mac}", _payload("ether", mac)
        if self.pairs:
            yield (
                PAIR_SET,
                f"ether {mac} . ip6 {addr}",
                {"concat": [_payload("ether", mac), _payload("ip6", addr)]},
            )

    def append(self, lines: list[str], *, ipv6_handle: int | None) -> None:
        if ipv6_handle is not None:
            lines.append(f"delete table netdev handle {ipv6_handle}")
        if not (self.macs or self.pairs):
            return
        self._append_sets(lines, "inet dcnmc")
        for name, expr, _ in self._actions(False):
            comment = (
                "LAN source MAC" if name == MAC_SET else "LAN source and destination"
            )
            lines.append(
                "add rule inet dcnmc forward meta nfproto ipv6 "
                f'iifname "{self.lan}" {expr} @{name} counter drop '
                f'comment "dcnmc blocked IPv6 {comment}"'
            )
        if self.mark is None:
            return
        mark = f"{self.mark:#010x}"
        inverse = f"{(0xFFFFFFFF ^ self.mark):#010x}"
        lines.extend(
            (
                f'add rule inet dcnmc forward meta nfproto ipv6 oifname "{self.lan}" '
                f"meta mark set meta mark | {mark}",
                f'create table netdev {TABLE} {{ comment "{OWNER}"; }}',
                f"add chain netdev {TABLE} external_to_lan {{ "
                f'type filter hook egress device "{self.lan}" '
                "priority 0; policy accept; }",
            )
        )
        self._append_sets(lines, f"netdev {TABLE}")
        for name, expr, _ in self._actions(True):
            lines.append(
                f"add rule netdev {TABLE} external_to_lan ether type ip6 "
                f"meta mark & {mark} == {mark} {expr} @{name} counter drop"
            )
        lines.append(
            f"add rule netdev {TABLE} external_to_lan ether type ip6 "
            f"meta mark & {mark} == {mark} meta mark set meta mark & {inverse}"
        )

    def _append_sets(self, lines, location):
        for name, kind, items in self.sets():
            if name == MAC_SET:
                elements = ", ".join(items)
            else:
                elements = ", ".join(f"{mac} . {ip}" for mac, ip in items)
            lines.append(
                f"add set {location} {name} {{ type {kind}; "
                f"elements = {{ {elements} }}; }}"
            )

    def inspect_rules(self, table_sets, rules, *, inbound=False):
        chain = "external_to_lan" if inbound else "forward"
        expected = []
        records = {}
        for name, kind, items in self.sets():
            observed = table_sets.get(name, {})
            actual_type = observed.get("type")
            actual_members = observed.get("elem", [])
            if name == MAC_SET:
                matches = actual_type == kind and sorted(actual_members) == list(items)
            else:
                matches = actual_type == ["ether_addr", "ipv6_addr"] and (
                    sorted(
                        (
                            normalize_mac(x["concat"][0]),
                            str(IPv6Address(x["concat"][1])),
                        )
                        for x in actual_members
                    )
                    == list(items)
                )
            if not matches:
                return False, {}
        if inbound:
            prefix = [
                _compare(_payload("ether", "type"), "ip6"),
                _compare({"&": [_meta("mark"), self.mark]}, self.mark),
            ]
        else:
            prefix = [
                _compare(_meta("nfproto"), "ipv6"),
                _compare(_meta("iifname"), self.lan),
            ]
        for name, _, payload in self._actions(inbound):
            expected.append(
                prefix + [_compare(payload, "@" + name), COUNTER, {"drop": None}]
            )
        if self.mark is not None and (self.macs or self.pairs):
            if inbound:
                rule = prefix + [
                    {
                        "mangle": {
                            "key": _meta("mark"),
                            "value": {"&": [_meta("mark"), 0xFFFFFFFF ^ self.mark]},
                        }
                    }
                ]
            else:
                rule = [
                    _compare(_meta("nfproto"), "ipv6"),
                    _compare(_meta("oifname"), self.lan),
                    {
                        "mangle": {
                            "key": _meta("mark"),
                            "value": {"|": [_meta("mark"), self.mark]},
                        }
                    },
                ]
            expected.append(rule)
        if len(rules) != len(expected):
            return False, {}
        for index, (rule, shape) in enumerate(zip(rules, expected, strict=True)):
            if rule.get("chain") != chain:
                return False, {}
            expr = list(rule.get("expr", []))
            for pos, item in enumerate(expr):
                if "counter" in item:
                    direction = "inbound" if inbound else "outbound"
                    records[f"IPv6 {direction} rule {index + 1}"] = {
                        k: int(item["counter"][k]) for k in ("packets", "bytes")
                    }
                    expr[pos] = COUNTER
            # nft can omit the explicit family check from its JSON when the
            # IPv6 payload in a concatenation already implies the dependency.
            pair_match = _compare(
                {
                    "concat": [
                        _payload("ether", "daddr" if inbound else "saddr"),
                        _payload("ip6", "saddr" if inbound else "daddr"),
                    ]
                },
                "@" + PAIR_SET,
            )
            if expr != shape and not (pair_match in shape and expr == shape[1:]):
                return False, {}
        return True, records
