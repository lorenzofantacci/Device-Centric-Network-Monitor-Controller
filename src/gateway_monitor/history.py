"""Bounded completed-flow summaries. Never accepts packets or native state."""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from threading import RLock
from typing import Any

from .config import HistoryConfig


class HistoryStore:
    def __init__(self, path: str | Path, config: HistoryConfig) -> None:
        self.config = config
        self.session = uuid.uuid4().hex
        self._lock = RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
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
        try:
            with self._lock, self._db:
                self._db.execute(
                    """
                    INSERT INTO flow_history
                        (session_id,flow_id,device_id,last_seen,summary)
                    VALUES (?,?,?,?,?) ON CONFLICT(session_id,flow_id) DO UPDATE SET
                    last_seen=excluded.last_seen, summary=excluded.summary
                """,
                    (
                        self.session,
                        summary["flow_id"],
                        summary["device_id"],
                        summary["last_seen"],
                        encoded,
                    ),
                )
                self._prune(now)
                self.writes += 1
        except sqlite3.Error as exc:
            self.error = type(exc).__name__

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

    def status(self) -> dict:
        return {
            "enabled": True,
            "healthy": self.error is None,
            "error": self.error,
            "writes": self.writes,
            "retention_days": self.config.retention_days,
            "max_rows": self.config.max_rows,
        }

    def close(self) -> None:
        with self._lock:
            self._db.close()
