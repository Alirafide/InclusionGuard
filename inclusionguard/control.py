"""Thread-safe pause/resume/cancel controls and safe checkpoint persistence."""
from __future__ import annotations

import json
import threading
from pathlib import Path


class ScanCancelled(RuntimeError):
    pass


class ScanControl:
    def __init__(self):
        self._condition = threading.Condition()
        self._paused = False
        self._cancelled = False
        self._checkpoint: dict = {}

    @property
    def paused(self) -> bool:
        with self._condition:
            return self._paused

    def pause(self) -> None:
        with self._condition:
            self._paused = True

    def resume(self) -> None:
        with self._condition:
            self._paused = False
            self._condition.notify_all()

    def cancel(self) -> None:
        with self._condition:
            self._cancelled = True
            self._paused = False
            self._condition.notify_all()

    def wait_if_paused(self) -> None:
        with self._condition:
            while self._paused and not self._cancelled:
                self._condition.wait()
            if self._cancelled:
                raise ScanCancelled("Scan cancelled; no additional requests will be sent.")

    def save_checkpoint(self, path: str | Path, *, target: str, requests_sent: int,
                       completed_items: int, report_path: str) -> Path:
        data = {
            "schema": 1, "target": target, "requests_sent": int(requests_sent),
            "completed_items": int(completed_items), "report_path": report_path,
            "resumable": False,
            "note": "State snapshot only. Re-running network probes requires a fresh authorization and scope validation.",
        }
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
        temporary.replace(destination)
        self._checkpoint = data
        return destination

    @staticmethod
    def load_checkpoint(path: str | Path, *, expected_target: str) -> dict:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("schema") != 1 or data.get("target") != expected_target:
            raise ValueError("Checkpoint schema or target does not match.")
        if data.get("resumable") is not False:
            raise ValueError("Unsupported checkpoint state.")
        return data
