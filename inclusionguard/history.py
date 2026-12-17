"""SQLite scan history and resumable, metadata-only checkpoints."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from datetime import datetime, timezone


class ScanHistory:
    def __init__(self, path: str | Path = "~/.inclusionguard/history.sqlite3"):
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    checkpoint TEXT NOT NULL DEFAULT '{}',
                    summary TEXT NOT NULL DEFAULT '{}'
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def create(self, target: str, mode: str = "lfi") -> int:
        now = datetime.now(timezone.utc).isoformat()
        from .autoscan import AutoScanner
        safe_target = AutoScanner._redact_url(target)
        with self._connect() as db:
            cur = db.execute("INSERT INTO scans(target,mode,status,created_at,updated_at) VALUES(?,?,?,?,?)",
                             (safe_target, mode, "running", now, now))
            return int(cur.lastrowid)

    def checkpoint(self, scan_id: int, state: dict, status: str = "paused") -> None:
        if status not in {"running", "paused", "interrupted"}:
            raise ValueError("Checkpoint status must be running, paused, or interrupted.")
        # Checkpoints are deliberately limited to scanner state, not response bodies or credentials.
        allowed = {"completed_items", "pending_items", "requests_sent", "progress", "phase"}
        safe = {}
        for key in allowed:
            value = state.get(key)
            if key in {"completed_items", "pending_items"} and isinstance(value, list):
                safe[key] = [item for item in value if type(item) is int][:500]
            elif key in {"requests_sent", "progress"} and type(value) is int:
                safe[key] = max(0, min(1000000 if key == "requests_sent" else 100, value))
            elif key == "phase" and isinstance(value, str):
                safe[key] = value[:64]
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            cur = db.execute(
                "UPDATE scans SET checkpoint=?,status=?,updated_at=? WHERE id=? AND status != 'completed'",
                (json.dumps(safe), status, now, scan_id),
            )
            if cur.rowcount != 1:
                row = db.execute("SELECT status FROM scans WHERE id=?", (scan_id,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown scan id: {scan_id}")
                raise ValueError("Completed scan history entries are immutable.")

    def finish(self, scan_id: int, summary: dict) -> None:
        allowed = {"requests_sent", "pages_discovered", "parameters_tested", "findings", "report"}
        safe = {key: summary[key] for key in allowed if key in summary and
                (type(summary[key]) is int or (key == "report" and isinstance(summary[key], str)))}
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            cur = db.execute(
                "UPDATE scans SET status='completed',summary=?,updated_at=? WHERE id=? AND status != 'completed'",
                (json.dumps(safe), now, scan_id),
            )
            if cur.rowcount != 1:
                row = db.execute("SELECT status FROM scans WHERE id=?", (scan_id,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown scan id: {scan_id}")
                raise ValueError("Scan history entry is already completed and cannot be rewritten.")

    def get(self, scan_id: int) -> dict:
        with self._connect() as db:
            row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError(f"Unknown scan id: {scan_id}")
        result = dict(row)
        result["checkpoint"] = json.loads(result["checkpoint"])
        result["summary"] = json.loads(result["summary"])
        return result

    def list(self, limit: int = 50) -> list[dict]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        with self._connect() as db:
            rows = db.execute("SELECT id,target,mode,status,created_at,updated_at FROM scans ORDER BY id DESC LIMIT ?",
                              (limit,)).fetchall()
        return [dict(row) for row in rows]

    def resumable(self, scan_id: int) -> dict:
        record = self.get(scan_id)
        if record["status"] not in {"paused", "interrupted"}:
            raise ValueError("Only paused or interrupted scans can be resumed.")
        return record


class ScanStopped(InterruptedError):
    """Raised at a safe request boundary when an operator stops a scan."""


class ScanControl:
    """Thread-safe cooperative pause/resume/stop primitive for scanner loops."""
    def __init__(self):
        self._state = "running"
        self._resume_event = threading.Event()
        self._resume_event.set()
        self._lock = threading.Lock()

    @property
    def state(self):
        with self._lock:
            return self._state

    def pause(self):
        with self._lock:
            if self._state == "running":
                self._state = "paused"
                self._resume_event.clear()

    def resume(self):
        with self._lock:
            if self._state == "paused":
                self._state = "running"
                self._resume_event.set()

    def stop(self):
        with self._lock:
            self._state = "stopped"
            self._resume_event.set()

    def checkpoint(self):
        # The event may wake just before pause() clears it. Re-check the
        # protected state after every wake and wait again if a pause raced
        # with wait(); otherwise a request could slip past the pause boundary.
        while True:
            self._resume_event.wait()
            with self._lock:
                state = self._state
            if state == "stopped":
                raise ScanStopped("Scan stopped at a safe request boundary.")
            if state == "paused":
                continue
            return {"state": state, "should_pause": False, "should_stop": False}
