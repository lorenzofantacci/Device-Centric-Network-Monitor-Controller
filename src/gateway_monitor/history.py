"""Bounded completed-flow summaries. Never accepts packets or native state."""

from __future__ import annotations

import json
import logging
import sqlite3
import time
import uuid
from collections import deque
from pathlib import Path
from threading import Lock, RLock
from typing import Any

from .config import HistoryConfig

LOG = logging.getLogger("dcnmc.history")
_MAX_PENDING = 4096
_UPSERT = """
    INSERT INTO flow_history (session_id,flow_id,device_id,last_seen,summary)
    VALUES (?,?,?,?,?) ON CONFLICT(session_id,flow_id) DO UPDATE SET
    last_seen=excluded.last_seen, summary=excluded.summary
"""


class HistoryStore:
    def __init__(
        self, path: str | Path, config: HistoryConfig, *, defer_writes: bool = False
    ) -> None:
        self.config = config
        self.session = uuid.uuid4().hex
        self._lock = RLock()
        self._defer_writes = defer_writes
        self._pending_lock = Lock()
        self._pending: deque[tuple] = deque()
        self.dropped = 0
        self._db = sqlite3.connect(
            str(path), check_same_thread=False, timeout=0.25 if defer_writes else 5
        )
        self._db.row_factory = sqlite3.Row
        self.error: str | None = None
        self.writes = 0
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS flow_history (
                history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                flow_id INTEGER NOT NULL,
                device_id INTEGER NOT NULL,
                last_seen REAL NOT NULL,
                summary TEXT NOT NULL,
                UNIQUE(session_id, flow_id)
            );
            CREATE INDEX IF NOT EXISTS flow_history_device_time
                ON flow_history(device_id, last_seen DESC, history_id DESC);
            CREATE INDEX IF NOT EXISTS flow_history_time ON flow_history(last_seen);
        """)
        self._db.commit()

    def record(self, summary: dict[str, Any], now: float) -> None:
        # Explicit whitelist: no arbitrary packet/native object serialization.
        allowed = {
            "flow_id",
            "device_id",
            "protocol",
            "device_ip",
            "device_port",
            "remote_ip",
            "remote_port",
            "first_seen",
            "last_seen",
            "duration_seconds",
            "upload_packets",
            "download_packets",
            "upload_bytes",
            "download_bytes",
            "status",
            "dns_name",
            "dns_observed_at",
            "active",
            "classification",
        }
        if set(summary) != allowed:
            raise ValueError("unexpected flow summary fields")
        encoded = json.dumps(summary, sort_keys=True, allow_nan=False)
        row = (
            self.session,
            summary["flow_id"],
            summary["device_id"],
            summary["last_seen"],
            encoded,
        )
        if self._defer_writes:
            with self._pending_lock:
                if len(self._pending) >= _MAX_PENDING:
                    self.dropped += 1
                else:
                    self._pending.append(row)
            return
        self._write((row,), now)

    def _write(self, rows: tuple, now: float) -> bool:
        try:
            with self._lock, self._db:
                self._db.executemany(_UPSERT, rows)
                self._prune(now)
        except sqlite3.Error as exc:
            self.error = type(exc).__name__
            return False
        self.error = None
        self.writes += len(rows)
        return True

    def flush(self, now: float) -> None:
        if not self._defer_writes:
            return
        # Only the expiry worker writes while live. Packets can append during
        # the transaction. Remove the committed prefix only after SQLite commits.
        with self._pending_lock:
            rows = tuple(self._pending)
        if self._write(rows, now):
            with self._pending_lock:
                for _ in rows:
                    self._pending.popleft()

    def _prune(self, now: float) -> None:
        self._db.execute(
            "DELETE FROM flow_history WHERE last_seen < ?",
            (now - self.config.retention_days * 86400,),
        )
        self._db.execute(
            """DELETE FROM flow_history WHERE history_id IN (
            SELECT history_id FROM flow_history
            ORDER BY last_seen DESC, history_id DESC LIMIT -1 OFFSET ?)
        """,
            (self.config.max_rows,),
        )

    def prune(self, now: float) -> None:
        if self._defer_writes:
            return
        try:
            with self._lock, self._db:
                self._prune(now)
        except sqlite3.Error as exc:
            self.error = type(exc).__name__

    def recent(self, device_id: int, limit: int = 100) -> tuple[dict, ...]:
        try:
            with self._lock:
                rows = self._db.execute(
                    """SELECT history_id,summary FROM flow_history
                    WHERE device_id=? ORDER BY last_seen DESC,history_id DESC LIMIT ?
                """,
                    (device_id, min(limit, 200)),
                ).fetchall()
            return tuple(
                {**json.loads(row["summary"]), "history_id": row["history_id"]}
                for row in rows
            )
        except (sqlite3.Error, json.JSONDecodeError) as exc:
            self.error = type(exc).__name__
            return ()

    def get(self, device_id: int, history_id: int) -> dict | None:
        try:
            with self._lock:
                row = self._db.execute(
                    """SELECT summary FROM flow_history
                    WHERE device_id=? AND history_id=?""",
                    (device_id, history_id),
                ).fetchone()
            return json.loads(row[0]) if row else None
        except (sqlite3.Error, json.JSONDecodeError) as exc:
            self.error = type(exc).__name__
            return None

    def search(self, term: str, device_id: int | None = None) -> list[dict]:
        # Input is a literal substring. Scan at most the latest 10,000 rows.
        predicate = "" if device_id is None else "WHERE device_id=?"
        parameters = () if device_id is None else (device_id,)
        try:
            with self._lock:
                rows = self._db.execute(
                    f"""SELECT history_id,summary FROM (
                            SELECT history_id,summary,last_seen FROM flow_history
                            {predicate} ORDER BY last_seen DESC,history_id DESC
                            LIMIT 10000
                        ) WHERE instr(lower(summary),lower(?)) > 0 OR ? = ''
                        ORDER BY last_seen DESC,history_id DESC LIMIT 200""",
                    (*parameters, term, term),
                ).fetchall()
            return [
                {**json.loads(row["summary"]), "history_id": row["history_id"]}
                for row in rows
            ]
        except (sqlite3.Error, json.JSONDecodeError) as exc:
            self.error = type(exc).__name__
            return []

    def status(self) -> dict:
        return {
            "enabled": True,
            "healthy": self.error is None and self.dropped == 0,
            "error": self.error,
            "writes": self.writes,
            "pending": len(self._pending),
            "dropped": self.dropped,
            "retention_days": self.config.retention_days,
            "max_rows": self.config.max_rows,
        }

    def close(self) -> None:
        self.flush(time.time())
        if self._pending:
            LOG.error(
                "History closed with %d unsaved flow summaries", len(self._pending)
            )
        with self._lock:
            self._db.close()
