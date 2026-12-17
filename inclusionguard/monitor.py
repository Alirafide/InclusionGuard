from __future__ import annotations

import sys
from typing import TextIO

from . import __version__
from .autoscan import AutoScanner


class ConsoleMonitor:
    """Human-readable, real-time monitor for scanner lifecycle events."""

    BAR_WIDTH = 20

    def __init__(self, target: str, mode: str = "lfi", stream: TextIO | None = None):
        self.target = AutoScanner._redact_url(target)
        self.mode = mode.upper()
        self.stream = stream or sys.stdout
        self._last_percent = -1
        self._tty = bool(getattr(self.stream, "isatty", lambda: False)())

    def _write(self, message: str = "") -> None:
        print(message, file=self.stream, flush=True)

    def start(self) -> None:
        self._write("╔════════════════════════════════════════════════════════════╗")
        self._write("║" + f"INCLUSIONGUARD v{__version__}".center(58) + "║")
        self._write("║                    LIVE SCAN MONITOR                      ║")
        self._write("╚════════════════════════════════════════════════════════════╝")
        self._write(f"[INFO] Target: {self.target}")
        self._write(f"[INFO] Mode: {self.mode}")
        self._write("[INFO] Live telemetry enabled; response bodies are never printed.")
        self._write("[INFO] Authorization confirmation is required before any requests are sent.")
        self._render_progress(0, force=True)

    def _render_progress(self, percent: int, force: bool = False) -> None:
        percent = max(0, min(100, int(percent)))
        if percent == self._last_percent and not force:
            return
        self._last_percent = percent
        filled = round(self.BAR_WIDTH * percent / 100)
        bar = "#" * filled + "-" * (self.BAR_WIDTH - filled)
        line = f"[PROGRESS] [{bar}] {percent:3d}%"
        if self._tty:
            self.stream.write("\r" + line + (" " * 8))
            self.stream.flush()
            if percent == 100:
                self._write()
        else:
            self._write(line)

    def fail(self, reason: str) -> None:
        self._write(f"\n[FAILED] {reason}")
        self._write(f"[PROGRESS] Scan stopped at {max(0, self._last_percent)}%; 100% is reserved for successful completion.")

    def __call__(self, event: dict[str, object]) -> None:
        kind = str(event.get("event", ""))
        message = str(event.get("message", ""))
        if kind == "progress":
            self._render_progress(int(event.get("percent", 0)))
        elif kind == "stage":
            self._write(f"\n[STAGE] {message}")
        elif kind == "page":
            self._write(f"[DISCOVERY] Page {event.get('page')}/{event.get('page_limit')}: {event.get('url')}")
        elif kind == "discovery_result":
            names = ", ".join(str(x) for x in event.get("parameters", [])) or "none observed"
            self._write(f"[DISCOVERY] Accepted same-origin page; parameters: {names}")
        elif kind == "info":
            self._write(f"[INFO] {message}: pages={event.get('pages')} requests={event.get('requests')}")
        elif kind == "parameter_start":
            self._write(f"\n[PARAMETER] {event.get('parameter')} | source={event.get('marker_kind')} | {event.get('endpoint')}")
        elif kind == "payload":
            self._write(f"[PAYLOAD {event.get('payload_index')}/{event.get('payload_total')}] {event.get('payload')}")
        elif kind == "request_start":
            self._write(f"[HTTP] {event.get('method', 'GET')} {event.get('url')} (request #{event.get('request')})")
        elif kind == "request_result":
            self._write(f"[HTTP] {event.get('method', 'GET')} status={event.get('status')} type={event.get('content_type') or 'unknown'} bytes={event.get('response_bytes')}")
        elif kind == "request_error":
            self._write(f"[WARN] Network request failed ({event.get('error')}); continuing within the request budget.")
        elif kind == "request_skipped":
            self._write("[WARN] Request skipped: safety request budget reached.")
        elif kind == "probe_skip":
            self._write(f"[INFO] {message} (remaining work items: {event.get('skipped', 0)})")
        elif kind == "analysis":
            self._write(f"[ANALYSIS] {message}: {event.get('indicator') or 'no canary indicator'} ({event.get('confidence') or 'n/a'})")
        elif kind == "finding":
            self._write(f"[FINDING] {message}: parameter={event.get('parameter')} confidence={event.get('confidence')} HTTP={event.get('status')} probes={event.get('payload_pair')}")
        elif kind == "complete":
            self._write("\n[COMPLETE] Scan finished and report saved.")
            self._write(f"[SUMMARY] Requests: {event.get('requests')} | Pages: {event.get('pages')} | Parameters tested: {event.get('parameters_tested')} | Findings: {event.get('findings')}")
            self._write(f"[REPORT] {event.get('report')}")
        elif kind == "discovery_complete":
            self._write(f"[DISCOVERY] Completed: {event.get('pages')} reachable pages; {event.get('requests')} requests.")
