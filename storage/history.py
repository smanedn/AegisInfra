"""SQLite history persistence for tracking audit scores and drift over time."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path
from typing import Any


class HistoryStore:
    """Manages local SQLite storage of historical AegisInfra audit snapshots."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        hostname TEXT NOT NULL,
                        score INTEGER NOT NULL,
                        critical INTEGER NOT NULL DEFAULT 0,
                        high INTEGER NOT NULL DEFAULT 0,
                        medium INTEGER NOT NULL DEFAULT 0,
                        low INTEGER NOT NULL DEFAULT 0,
                        info INTEGER NOT NULL DEFAULT 0,
                        total_findings INTEGER NOT NULL DEFAULT 0,
                        payload_json TEXT NOT NULL
                    )
                    """
                )

    def save_run(self, payload: dict[str, Any]) -> int:
        """Persist a serialized JSON report payload and return its row id."""
        meta = payload.get("metadata") or {}
        score_obj = payload.get("score") or {}
        summary = payload.get("summary") or {}

        timestamp = str(meta.get("timestamp") or payload.get("timestamp") or "")
        hostname = str(meta.get("hostname") or payload.get("hostname") or "unknown")
        score = int(score_obj.get("current", 100)) if isinstance(score_obj, dict) else 100
        total_findings = int(meta.get("total_findings", len(payload.get("findings") or [])))
        serialized = json.dumps(payload, ensure_ascii=False)

        with contextlib.closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO audit_runs (
                        timestamp, hostname, score, critical, high, medium, low, info, total_findings, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        hostname,
                        score,
                        int(summary.get("CRITICAL", 0)),
                        int(summary.get("HIGH", 0)),
                        int(summary.get("MEDIUM", 0)),
                        int(summary.get("LOW", 0)),
                        int(summary.get("INFO", 0)),
                        total_findings,
                        serialized,
                    ),
                )
                return int(cursor.lastrowid or 0)

    def list_runs(self, limit: int = 10, hostname: str | None = None) -> list[dict[str, Any]]:
        """Return historical audit run summaries ordered newest first."""
        safe_limit = max(1, int(limit))
        query = (
            "SELECT id, timestamp, hostname, score, critical, high, medium, low, info, total_findings "
            "FROM audit_runs"
        )
        params: list[Any] = []
        if hostname:
            query += " WHERE hostname = ?"
            params.append(hostname)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(safe_limit)

        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def get_latest_payload(self, hostname: str | None = None) -> dict[str, Any] | None:
        """Return the most recent saved JSON payload (optionally filtered by hostname)."""
        query = "SELECT payload_json FROM audit_runs"
        params: list[Any] = []
        if hostname:
            query += " WHERE hostname = ?"
            params.append(hostname)
        query += " ORDER BY id DESC LIMIT 1"

        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(query, params).fetchone()
            if row is None:
                return None
            data = json.loads(str(row["payload_json"]))
            return data if isinstance(data, dict) else None

    def get_score_trend(self, hostname: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        """Return chronological score points (oldest to newest) for sparkline plotting."""
        runs = self.list_runs(limit=limit, hostname=hostname)
        runs.reverse()
        return [{"timestamp": r["timestamp"], "score": int(r["score"])} for r in runs]
