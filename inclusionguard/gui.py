"""Tkinter desktop front-end with live events and cooperative pause/resume/stop."""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

from .autoscan import AutoScanner
from .history import ScanControl, ScanHistory


class InclusionGuardGUI:
    def __init__(self, root=None):
        self.root = root or tk.Tk()
        self.root.title("InclusionGuard 3.0.0")
        self.root.geometry("960x680")
        self.events = queue.Queue()
        self.control = None
        self.worker = None
        self._build()
        self.root.after(100, self._drain)

    def _build(self):
        frame = ttk.Frame(self.root, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="INCLUSIONGUARD 3.0.0", font=("TkDefaultFont", 20, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Authorized LFI / Path Traversal Assessment").pack(anchor="w", pady=(0, 12))
        self.target = tk.StringVar()
        ttk.Label(frame, text="Target URL").pack(anchor="w")
        ttk.Entry(frame, textvariable=self.target).pack(fill="x")
        self.output = tk.StringVar(value="inclusionguard-report.html")
        ttk.Label(frame, text="Report path").pack(anchor="w", pady=(8, 0))
        row = ttk.Frame(frame); row.pack(fill="x")
        ttk.Entry(row, textvariable=self.output).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse", command=self._choose).pack(side="right", padx=(8, 0))
        controls = ttk.Frame(frame); controls.pack(fill="x", pady=10)
        ttk.Button(controls, text="Start scan", command=self.start).pack(side="left")
        ttk.Button(controls, text="Pause", command=self.pause).pack(side="left", padx=6)
        ttk.Button(controls, text="Resume", command=self.resume).pack(side="left")
        ttk.Button(controls, text="Stop", command=self.stop).pack(side="left", padx=6)
        self.progress = tk.IntVar(value=0)
        ttk.Progressbar(frame, maximum=100, variable=self.progress).pack(fill="x", pady=8)
        self.status = ttk.Label(frame, text="Idle — explicit authorization is required.")
        self.status.pack(anchor="w")
        self.log = tk.Text(frame, height=26, wrap="word", state="disabled")
        self.log.pack(fill="both", expand=True, pady=8)

    def _choose(self):
        path = filedialog.asksaveasfilename(defaultextension=".html",
            filetypes=[("HTML", "*.html"), ("JSON", "*.json"), ("SARIF", "*.sarif")])
        if path:
            self.output.set(path)

    def _log(self, line):
        self.log.configure(state="normal")
        self.log.insert("end", line + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def start(self):
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("Scan running", "A scan is already running.")
            return
        target = self.target.get().strip()
        if not target.startswith(("http://", "https://")):
            messagebox.showerror("Invalid target", "Enter an absolute HTTP(S) URL.")
            return
        if not messagebox.askyesno("Authorization", "I own this target or have explicit written permission to test it. Continue?"):
            return
        self.progress.set(0)
        self.control = ScanControl()
        self.status.configure(text="Initializing scan…")
        output_path = self.output.get()
        self.worker = threading.Thread(target=self._run_scan, args=(target, output_path), daemon=True)
        self.worker.start()

    def _run_scan(self, target, output_path):
        history = ScanHistory()
        scan_id = None
        try:
            scanner = AutoScanner(target, output=output_path, progress_callback=self.events.put,
                                  control=self.control)
            scan_id = history.create(AutoScanner._redact_url(target), "lfi")
            report = scanner.scan()
            history.finish(scan_id, {"requests_sent": report.requests_sent,
                "pages_discovered": report.pages_discovered, "parameters_tested": report.parameters_tested,
                "findings": len(report.findings), "report": str(Path(output_path).resolve())})
            self.events.put({"event": "gui_status", "message": "Scan completed and report saved."})
        except Exception as exc:
            if scan_id is not None:
                try:
                    history.checkpoint(scan_id, {"phase": "interrupted"}, status="interrupted")
                except Exception:
                    pass
            self.events.put({"event": "gui_error", "message": f"{type(exc).__name__}: {exc}"})

    def pause(self):
        if self.control:
            self.control.pause()
            self.status.configure(text="Pause requested; current request will finish safely.")

    def resume(self):
        if self.control:
            self.control.resume()
            self.status.configure(text="Resuming at the next safe checkpoint.")

    def stop(self):
        if self.control:
            self.control.stop()
            self.status.configure(text="Stop requested; no further requests will be sent.")

    def _drain(self):
        try:
            while True:
                event = self.events.get_nowait()
                if isinstance(event, dict):
                    kind = event.get("event")
                    message = str(event.get("message", ""))
                    if kind == "progress":
                        self.progress.set(int(event.get("percent", 0)))
                    if kind == "gui_status":
                        self.status.configure(text=message)
                    elif kind == "gui_error":
                        self.status.configure(text="Scan stopped or failed.")
                        self._log("[ERROR] " + message)
                    elif kind == "stage":
                        self._log("[STAGE] " + message)
                    elif kind == "payload":
                        self._log(f"[PAYLOAD {event.get('payload_index')}/{event.get('payload_total')}] {event.get('payload')}")
                    elif kind == "request_start":
                        self._log(f"[HTTP] GET {event.get('url')} request #{event.get('request')}")
                    elif kind == "request_result":
                        self._log(f"[HTTP] {event.get('status')} {event.get('content_type')} {event.get('response_bytes')} bytes")
                    elif kind == "analysis":
                        self._log(f"[ANALYSIS] {message}: {event.get('indicator') or 'no indicator'}")
                    elif kind == "finding":
                        self._log(f"[FINDING] {message} ({event.get('confidence')})")
                    elif kind == "complete":
                        self._log(f"[COMPLETE] {event.get('report')} | findings={event.get('findings')}")
                else:
                    self._log(str(event))
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def run(self):
        self.root.mainloop()


def main():
    InclusionGuardGUI().run()


if __name__ == "__main__":
    main()
