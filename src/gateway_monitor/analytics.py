"""Bounded minute counters and local security observations."""

from __future__ import annotations

import json
import sqlite3
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass
from ipaddress import IPv4Address
from math import sqrt
from pathlib import Path
from statistics import median
from threading import Lock

from .config import AnalyticsConfig

WINDOWS = {
    "1h": (3600, 60),
    "24h": (86400, 900),
    "7d": (604800, 3600),
    "30d": (2592000, 86400),
    "90d": (7776000, 604800),
}
_PENDING_LIMIT = 8192
_EVENT_LIMIT = 2000
_PROFILE_LIMIT = 256
_CADENCE_LIMIT = 1024
_ROUTINE_PORTS = frozenset({53, 67, 68, 123, 853, 5353})


def _indicators(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    with path.open("rb") as f:
        data = f.read(262145)
    if len(data) > 262144:
        raise ValueError("analytics.indicator_file is too large")
    result = {}
    for line in data.decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split("\t")
        if (
            len(fields) != 2
            or not 1 <= len(fields[1].strip()) <= 120
            or not fields[1].isprintable()
            or len(result) >= 4096
        ):
            raise ValueError("Indicators require IPv4<TAB>source, at most 4096 rows")
        result[str(IPv4Address(fields[0]))] = fields[1].strip()
    return result


class _Window:
    def __init__(self, minute: int) -> None:
        self.minute = minute
        self.connections = 0
        self.peers: set[str] = set()
        self.ports_by_peer: dict[str, set[int]] = defaultdict(set)
        self.peers_by_port: dict[int, set[str]] = defaultdict(set)
        self.emitted: set[str] = set()


@dataclass(slots=True)
class _Profile:
    minutes: int = 0
    mean: float = 0.0
    variance: float = 0.0
    last_alert: float | None = None

    def limit(self) -> float:
        return max(16, 2 * self.mean, self.mean + 4 * max(3, sqrt(self.variance)))

    def learn(self, count: int) -> None:
        if self.minutes == 0:
            self.mean = count
        else:
            delta = count - self.mean
            self.mean += delta / 8
            self.variance = (self.variance + delta * delta / 8) * 7 / 8
        self.minutes = min(self.minutes + 1, 1_000_000)


class AnalyticsStore:
    def __init__(self, path: str | Path, config: AnalyticsConfig) -> None:
        self.config = config
        self.indicators = _indicators(config.indicator_file)
        self._pending: dict[tuple[int, int, str], list[int]] = {}
        self._events: list[tuple] = []
        self._windows: OrderedDict[int, _Window] = OrderedDict()
        self._profiles: OrderedDict[int, _Profile] = OrderedDict()
        self._cadence: OrderedDict[tuple[int, str, int], deque[float]] = OrderedDict()
        self._pending_lock = Lock()
        self._db_lock = Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=0.5)
        self._db.row_factory = sqlite3.Row
        self.error: str | None = None
        self.dropped_buckets = 0
        self.dropped_events = 0
        self._pruned_minute: int | None = None
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS traffic_minutes (
                minute INTEGER NOT NULL,
                device_id INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                upload_bytes INTEGER NOT NULL,
                download_bytes INTEGER NOT NULL,
                upload_packets INTEGER NOT NULL,
                download_packets INTEGER NOT NULL,
                PRIMARY KEY(minute, device_id, protocol)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS traffic_device_minute
                ON traffic_minutes(device_id, minute);
            CREATE TABLE IF NOT EXISTS security_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                observed_at INTEGER NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                evidence TEXT NOT NULL,
                disposition TEXT NOT NULL DEFAULT 'open'
            );
        """)

    def observe(self, timestamp, device_id, protocol, direction, ip_bytes, answers):
        minute = int(timestamp) // 60 * 60
        key = (minute, device_id, protocol)
        with self._pending_lock:
            if key not in self._pending and len(self._pending) >= _PENDING_LIMIT:
                self.dropped_buckets += 1
            else:
                bucket = self._pending.setdefault(key, [0, 0, 0, 0])
                index = 0 if direction == "upload" else 1
                bucket[index] += ip_bytes
                bucket[index + 2] += 1
            if self.config.security_enabled and direction == "download" and answers:
                longest = max(
                    (len(label) for rr in answers[:16] for label in rr.name.split(".")),
                    default=0,
                )
                if longest >= 53:
                    window = self._window(device_id, minute)
                    self._alert(
                        window,
                        device_id,
                        timestamp,
                        "long_dns_label",
                        "info",
                        "low",
                        {"label_length": longest},
                    )

    def _window(self, device_id, minute):
        window = self._windows.get(device_id)
        if window is None or window.minute != minute:
            if window is not None and window.connections and minute > window.minute:
                if device_id not in self._profiles:
                    self._profiles[device_id] = _Profile()
                profile = self._profiles[device_id]
                self._profiles.move_to_end(device_id)
                if len(self._profiles) > _PROFILE_LIMIT:
                    self._profiles.popitem(last=False)
                if profile.minutes < 8 or window.connections < profile.limit():
                    profile.learn(window.connections)
            window = self._windows[device_id] = _Window(minute)
        self._windows.move_to_end(device_id)
        if len(self._windows) > 256:
            self._windows.popitem(last=False)
        return window

    def profiles(self, device_id: int | None = None) -> list[dict]:
        with self._pending_lock:
            return [
                {
                    "device_id": key,
                    "minutes": profile.minutes,
                    "mean": round(profile.mean, 1),
                    "deviation": round(sqrt(profile.variance), 1),
                }
                for key, profile in reversed(self._profiles.items())
                if profile.minutes and (device_id is None or key == device_id)
            ]

    def new_connection(self, timestamp, device_id, peer, port, tcp_syn):
        if not self.config.security_enabled:
            return
        minute = int(timestamp) // 60 * 60
        with self._pending_lock:
            w = self._window(device_id, minute)
            w.connections += 1
            profile = self._profiles.get(device_id)
            if (
                profile is not None
                and profile.minutes >= 8
                and profile.limit() <= w.connections < self.config.connection_threshold
                and (
                    profile.last_alert is None or timestamp - profile.last_alert >= 900
                )
            ):
                self._alert(
                    w,
                    device_id,
                    timestamp,
                    "connection_rate_anomaly",
                    "info",
                    "low",
                    {
                        "connections_this_minute": w.connections,
                        "expected": round(profile.mean, 1),
                        "learned_minutes": profile.minutes,
                    },
                )
                profile.last_alert = timestamp
            if len(w.peers) < 256:
                w.peers.add(peer)
            if w.connections >= self.config.connection_threshold:
                self._alert(
                    w,
                    device_id,
                    timestamp,
                    "connection_frequency",
                    "info",
                    "low",
                    {"connections": w.connections, "window": 60},
                )
            if len(w.peers) >= self.config.fanout_threshold:
                self._alert(
                    w,
                    device_id,
                    timestamp,
                    "destination_fanout",
                    "info",
                    "low",
                    {"peers": len(w.peers), "window": 60},
                )
            if peer in self.indicators:
                self._alert(
                    w,
                    device_id,
                    timestamp,
                    "local_indicator",
                    "warning",
                    "medium",
                    {
                        "peer": peer,
                        "source": self.indicators[peer],
                    },
                )
            if tcp_syn and w.connections <= 512:
                w.ports_by_peer[peer].add(port)
                w.peers_by_port[port].add(peer)
                if len(w.ports_by_peer[peer]) >= self.config.scan_threshold:
                    self._alert(
                        w,
                        device_id,
                        timestamp,
                        "vertical_scan_pattern",
                        "warning",
                        "low",
                        {
                            "peer": peer,
                            "ports": len(w.ports_by_peer[peer]),
                            "window": 60,
                        },
                    )
                if len(w.peers_by_port[port]) >= self.config.scan_threshold:
                    self._alert(
                        w,
                        device_id,
                        timestamp,
                        "horizontal_scan_pattern",
                        "warning",
                        "low",
                        {
                            "port": port,
                            "peers": len(w.peers_by_port[port]),
                            "window": 60,
                        },
                    )

    def completed_connection(
        self,
        start: float,
        end: float,
        device_id: int,
        peer: str,
        port: int,
        ip_bytes: int,
    ) -> None:
        if (
            not self.config.security_enabled
            or port in _ROUTINE_PORTS
            or not 0 < end - start <= 10
            or ip_bytes > 65536
        ):
            return
        key = (device_id, peer, port)
        with self._pending_lock:
            history = self._cadence.get(key)
            if history is None:
                history = self._cadence[key] = deque(maxlen=7)
            self._cadence.move_to_end(key)
            if len(self._cadence) > _CADENCE_LIMIT:
                self._cadence.popitem(last=False)
            if history and start <= history[-1]:
                return
            if history and start - history[-1] > 600:
                history.clear()
            history.append(start)
            if len(history) < 7:
                return
            times = list(history)
            gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
            center = median(gaps)
            spread = max(gaps) - min(gaps)
            if 10 <= center <= 600 and spread <= max(2, 0.1 * center):
                self._alert(
                    self._window(device_id, int(end) // 60 * 60),
                    device_id,
                    end,
                    "periodic_connections",
                    "info",
                    "low",
                    {
                        "peer": peer,
                        "port": port,
                        "samples": len(history),
                        "median_interval_seconds": round(center, 1),
                        "interval_spread_seconds": round(spread, 1),
                    },
                )
                history.clear()
                history.append(start)

    def _alert(
        self, window, device_id, timestamp, kind, severity, confidence, evidence
    ):
        if kind in window.emitted:
            return
        window.emitted.add(kind)
        if len(self._events) >= 256:
            self.dropped_events += 1
            return
        self._events.append(
            (
                device_id,
                int(timestamp),
                kind,
                severity,
                confidence,
                json.dumps(evidence),
            )
        )

    def flush(self, now: float) -> None:
        minute = int(now) // 60
        with self._pending_lock:
            buckets, events = self._pending, self._events
            self._pending, self._events = {}, []
        if not buckets and not events and self._pruned_minute == minute:
            return
        try:
            with self._db_lock, self._db:
                self._db.executemany(
                    """
                    INSERT INTO traffic_minutes VALUES (?,?,?,?,?,?,?)
                    ON CONFLICT(minute,device_id,protocol) DO UPDATE SET
                    upload_bytes=upload_bytes+excluded.upload_bytes,
                    download_bytes=download_bytes+excluded.download_bytes,
                    upload_packets=upload_packets+excluded.upload_packets,
                    download_packets=download_packets+excluded.download_packets
                """,
                    ((*key, *value) for key, value in buckets.items()),
                )
                self._db.executemany(
                    """
                    INSERT INTO security_events
                        (device_id,observed_at,kind,severity,confidence,evidence)
                    VALUES (?,?,?,?,?,?)
                """,
                    events,
                )
                cutoff = int(now) - self.config.retention_days * 86400
                if self._pruned_minute != minute:
                    self._db.execute(
                        "DELETE FROM traffic_minutes WHERE minute<?", (cutoff,)
                    )
                    self._db.execute(
                        "DELETE FROM security_events WHERE observed_at<?", (cutoff,)
                    )
                self._db.execute(
                    """
                    DELETE FROM traffic_minutes WHERE (minute,device_id,protocol) IN (
                        SELECT minute,device_id,protocol FROM traffic_minutes
                        ORDER BY minute DESC,device_id DESC,protocol DESC
                        LIMIT -1 OFFSET ?
                    )
                """,
                    (self.config.max_rows,),
                )
                if events:
                    self._db.execute(
                        """
                        DELETE FROM security_events WHERE event_id IN (
                            SELECT event_id FROM security_events
                            ORDER BY event_id DESC LIMIT -1 OFFSET ?
                        )
                    """,
                        (_EVENT_LIMIT,),
                    )
        except sqlite3.Error as exc:
            with self._pending_lock:
                self.error = type(exc).__name__
                self.dropped_buckets += len(buckets)
                self.dropped_events += len(events)
        else:
            self.error = None
            self._pruned_minute = minute

    def series(self, now, window, device_id=None):
        span, step = WINDOWS[window]
        # Weekly bars start at Monday 00:00 UTC.
        offset = 259200 if step == 604800 else 0
        start = int(now - span) + 1
        device_predicate = "" if device_id is None else "AND device_id=?"
        args = (offset, step, step, offset, start // 60 * 60, int(now))
        if device_id is not None:
            args += (device_id,)
        with self._db_lock:
            rows = self._db.execute(
                f"""SELECT ((minute+?)/?)*?-? AS bucket, protocol,
                       sum(upload_bytes) AS upload_bytes,
                       sum(download_bytes) AS download_bytes,
                       sum(upload_packets) AS upload_packets,
                       sum(download_packets) AS download_packets
                    FROM traffic_minutes WHERE minute>=? AND minute<=?
                    {device_predicate}
                    GROUP BY bucket,protocol ORDER BY bucket,protocol""",
                args,
            ).fetchall()
        return {
            "step": step,
            "start": start,
            "end": int(now),
            "series": [dict(row) for row in rows],
        }

    def events(self, device_id=None):
        with self._db_lock:
            if device_id is None:
                rows = self._db.execute(
                    "SELECT * FROM security_events ORDER BY event_id DESC LIMIT 100"
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM security_events WHERE device_id=? "
                    "ORDER BY event_id DESC LIMIT 100",
                    (device_id,),
                ).fetchall()
        return [{**dict(row), "evidence": json.loads(row["evidence"])} for row in rows]

    def disposition(self, event_id, action):
        if action not in {"acknowledged", "dismissed"}:
            raise ValueError("Invalid event action")
        with self._db_lock, self._db:
            return bool(
                self._db.execute(
                    "UPDATE security_events SET disposition=? WHERE event_id=?",
                    (action, event_id),
                ).rowcount
            )

    def status(self):
        with self._pending_lock:
            return {
                "enabled": True,
                "healthy": self.error is None,
                "error": self.error,
                "pending_buckets": len(self._pending),
                "dropped_buckets": self.dropped_buckets,
                "dropped_events": self.dropped_events,
            }

    def close(self):
        with self._db_lock:
            self._db.close()
