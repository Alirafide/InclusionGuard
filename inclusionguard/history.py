"""Local SQLite scan history. Stores summaries and redacted reports only."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ScanHistory:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else Path.home() / ".inclusionguard" / "history.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL, target TEXT NOT NULL, mode TEXT NOT NULL,
                requests_sent INTEGER NOT NULL, findings INTEGER NOT NULL,
                report_json TEXT NOT NULL
            )""")

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA journal_mode=WAL")
        return db

    def add(self, report: Any) -> int:
        data = report.to_dict() if hasattr(report, "to_dict") else dict(report)
        target = str(data.get("target", ""))
        # Reports are expected to be redacted by the scanner; never store response bodies.
        if any(key in data for key in ("response_body", "raw_response", "cookies", "authorization")):
            raise ValueError("History refuses reports containing raw response or credential fields.")
        with self._connect() as db:
            cursor = db.execute(
                "INSERT INTO scans(created_at,target,mode,requests_sent,findings,report_json) VALUES(?,?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), target, str(data.get("mode", "")),
                 int(data.get("requests_sent", 0)), len(data.get("findings", [])),
                 json.dumps(data, ensure_ascii=False)),
            )
            return int(cursor.lastrowid)

    def list(self, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._connect() as db:
            rows = db.execute(
                "SELECT id,created_at,target,mode,requests_sent,findings FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        keys = ("id", "created_at", "target", "mode", "requests_sent", "findings")
        return [dict(zip(keys, row)) for row in rows]

    def get(self, scan_id: int) -> dict | None:
        with self._connect() as db:
            row = db.execute("SELECT report_json FROM scans WHERE id=?", (int(scan_id),)).fetchone()
        return json.loads(row[0]) if row else None
