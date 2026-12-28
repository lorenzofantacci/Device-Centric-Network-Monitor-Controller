"""Stored operator policy and deterministic resolution of active restrictions."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock

_MAX_RULES = 128
_DOMAIN = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


def utc_input(text: str) -> float | None:
    if not text:
        return None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", text):
        raise ValueError("Enter a valid date and time in UTC")
    return datetime.fromisoformat(text).replace(tzinfo=UTC).timestamp()


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: int
    kind: str
    device: int | None
    group: str
    starts: float | None = None
    ends: float | None = None
    priority: int = 50
    upload: int | None = None
    download: int | None = None
    destination: str = ""
    evidence: str = ""

    def validate(self) -> None:
        if (self.device is None) == (not self.group):
            raise ValueError("Choose one device or group")
        if self.device is not None and (
            type(self.device) is not int or not 0 < self.device < 2**63
        ):
            raise ValueError("Invalid device ID")
        if len(self.group) > 48 or not self.group.isprintable() and self.group:
            raise ValueError("Invalid group name")
        if self.kind not in {"limit", "block", "quarantine", "destination"}:
            raise ValueError("Invalid policy action")
        if type(self.priority) is not int or not 0 <= self.priority <= 100:
            raise ValueError("Priority must be between 0 and 100")
        if any(
            t is not None and not math.isfinite(t) for t in (self.starts, self.ends)
        ):
            raise ValueError("Invalid UTC policy window")
        if (
            self.starts is not None
            and self.ends is not None
            and self.starts >= self.ends
        ):
            raise ValueError("End must follow start")
        rates = (self.upload, self.download)
        if self.kind == "limit":
            if all(v is None for v in rates) or any(
                v is not None and (type(v) is not int or not 0 <= v <= 10000)
                for v in rates
            ):
                raise ValueError(
                    "Enter at least one directional rate from 0 to 10000 Mb/s"
                )
        elif any(v is not None for v in rates):
            raise ValueError("Rates are only for bandwidth policies")
        if bool(self.destination) != (self.kind == "destination"):
            raise ValueError("Destination policies require an exact IP")
        if self.evidence and (
            self.kind != "destination"
            or not _DOMAIN.fullmatch(self.evidence)
            or self.ends is None
        ):
            raise ValueError(
                "A DNS evidence label requires an exact-IP rule with an end time"
            )

    def active(self, now: float) -> bool:
        return (self.starts is None or self.starts <= now) and (
            self.ends is None or now < self.ends
        )


@dataclass(frozen=True, slots=True)
class Decision:
    blocked: tuple[int, ...]
    destinations: tuple[tuple[int, str], ...]
    rates: tuple[tuple[int, int, int, int], ...]


def resolve(rules: tuple[Rule, ...], groups: dict[int, str], now: float) -> Decision:
    blocked = set()
    destinations = set()
    rates = {}
    for rule in sorted(
        (r for r in rules if r.active(now)),
        key=lambda r: (r.priority, r.device is not None, r.rule_id),
    ):
        targets = (
            (rule.device,)
            if rule.device is not None
            else (device for device, group in groups.items() if group == rule.group)
        )
        for device in targets:
            if rule.kind in {"block", "quarantine"}:
                blocked.add(device)
            elif rule.kind == "destination":
                destinations.add((device, rule.destination))
            else:
                up, down, priority = rates.get(device, (0, 0, 0))
                rates[device] = (
                    up if rule.upload is None else rule.upload,
                    down if rule.download is None else rule.download,
                    rule.priority,
                )
    return Decision(
        tuple(sorted(blocked)),
        tuple(sorted(destinations)),
        tuple(
            (device, *rate)
            for device, rate in sorted(rates.items())
            if device not in blocked
        ),
    )


class OperatorStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=2)
        with self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS operator_rules (
                    rule_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    body TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operator_settings (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operator_audit (
                    entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred REAL NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL
                );
            """)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def rules(self) -> tuple[Rule, ...]:
        with self._lock:
            rows = self._db.execute(
                "SELECT rule_id, body FROM operator_rules ORDER BY rule_id"
            )
            return tuple(Rule(rule_id=key, **json.loads(body)) for key, body in rows)

    def save(
        self,
        rule: Rule,
        *,
        replace_id: int | None = None,
        expected: str = "",
        require_existing_device: bool = False,
    ) -> int:
        rule.validate()
        values = asdict(rule)
        del values["rule_id"]
        body = json.dumps(values, sort_keys=True)
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if require_existing_device and rule.device is not None:
                if (
                    self._db.execute(
                        "SELECT 1 FROM devices WHERE device_id=?", (rule.device,)
                    ).fetchone()
                    is None
                ):
                    raise KeyError(rule.device)
            if replace_id is None:
                if (
                    self._db.execute("SELECT count(*) FROM operator_rules").fetchone()[
                        0
                    ]
                    >= _MAX_RULES
                ):
                    raise ValueError(
                        "Remove expired or unused rules before adding more"
                    )
                cursor = self._db.execute(
                    "INSERT INTO operator_rules(body) VALUES (?)", (body,)
                )
                rule_id = int(cursor.lastrowid)
                self._audit("Rule created", {"id": rule_id, "rule": values})
            else:
                old = self._db.execute(
                    "SELECT body FROM operator_rules WHERE rule_id=?", (replace_id,)
                ).fetchone()
                if old is None or rule_revision(old[0]) != expected:
                    raise ValueError(
                        "Policy was changed in another session. Reload before editing."
                    )
                self._db.execute(
                    "UPDATE operator_rules SET body=? WHERE rule_id=?",
                    (body, replace_id),
                )
                rule_id = replace_id
                self._audit(
                    "Rule edited",
                    {"id": rule_id, "from": json.loads(old[0]), "rule": values},
                )
            return rule_id

    def remove(self, rule_id: int, expected: str) -> None:
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            old = self._db.execute(
                "SELECT body FROM operator_rules WHERE rule_id=?", (rule_id,)
            ).fetchone()
            if old is None or rule_revision(old[0]) != expected:
                raise ValueError(
                    "Policy was changed in another session. Reload before removing."
                )
            self._db.execute("DELETE FROM operator_rules WHERE rule_id=?", (rule_id,))
            self._audit("Rule removed", {"id": rule_id, "rule": json.loads(old[0])})

    def get(self, key: str, default=None):
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM operator_settings WHERE key=?", (key,)
            ).fetchone()
            return json.loads(row[0]) if row else default

    def create_group(self, value: str) -> None:
        name = value.strip()
        if not 1 <= len(name) <= 48 or not name.isprintable():
            raise ValueError("Group names must be 1–48 printable characters")
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            groups = set(self.get("groups", []))
            if name in groups:
                return
            if len(groups) >= 64:
                raise ValueError("Group capacity reached")
            self._db.execute(
                "INSERT INTO operator_settings VALUES('groups',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(sorted(groups | {name})),),
            )
            self._audit("Group created", {"name": name})

    def put(self, key: str, value, *, audit: bool = False) -> None:
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO operator_settings VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value)),
            )
            if audit:
                self._audit("Setting changed", {key: value})

    def audit(self, action: str, detail: dict) -> None:
        with self._lock, self._db:
            self._audit(action, detail)

    def _audit(self, action: str, detail: dict) -> None:
        cursor = self._db.execute(
            "INSERT INTO operator_audit(occurred,action,detail) VALUES (?, ?, ?)",
            (time.time(), action, json.dumps(detail)),
        )
        self._db.execute(
            "DELETE FROM operator_audit WHERE entry_id<=?", (cursor.lastrowid - 1024,)
        )

    def events(self) -> tuple[tuple, ...]:
        with self._lock:
            return tuple(
                self._db.execute(
                    "SELECT occurred, action, detail FROM operator_audit "
                    "ORDER BY entry_id DESC LIMIT 80"
                )
            )


def rule_revision(rule: Rule | str) -> str:
    from hashlib import sha256

    if isinstance(rule, Rule):
        values = asdict(rule)
        del values["rule_id"]
        rule = json.dumps(values, sort_keys=True)
    return sha256(rule.encode()).hexdigest()
