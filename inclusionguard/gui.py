"""Optional Tkinter desktop interface; scanning runs off the UI thread."""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import messagebox, filedialog, ttk

from .autoscan import AutoScanner
from .control import ScanControl, ScanCancelled
from .history import ScanHistory
from .payloads import PayloadInspector


class InclusionGuardApp:
    def __init__(self, root=None):
        self.root = root or tk.Tk()
        self.root.title("InclusionGuard 3.0.0 — Security Assessment")
        self.root.geometry("900x620")
        self.events = queue.Queue()
        self.control = None
        self.worker = None
        self._build()
        self.root.after(100, self._drain)

    def _build(self):
        frame = ttk.Frame(self.root, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="INCLUSIONGUARD", font=("Segoe UI", 18, "bold")).pack(anchor="w")
        self.url = tk.StringVar()
        ttk.Label(frame, text="Authorized target URL").pack(anchor="w", pady=(12, 2))
        ttk.Entry(frame, textvariable=self.url).pack(fill="x")
        self.output = tk.StringVar(value="inclusionguard-report.json")
        ttk.Label(frame, text="Report output").pack(anchor="w", pady=(8, 2))
        ttk.Entry(frame, textvariable=self.output).pack(fill="x")
        controls = ttk.Frame(frame); controls.pack(anchor="w", pady=10)
        ttk.Button(controls, text="Start scan", command=self.start).pack(side="left", padx=3)
        ttk.Button(controls, text="Pause", command=self.pause).pack(side="left", padx=3)
        ttk.Button(controls, text="Resume", command=self.resume).pack(side="left", padx=3)
        ttk.Button(controls, text="Cancel", command=self.cancel).pack(side="left", padx=3)
        ttk.Button(controls, text="Payload Inspector", command=self.inspect_payloads).pack(side="left", padx=3)
        ttk.Button(controls, text="Scan History", command=self.show_history).pack(side="left", padx=3)
        self.progress = ttk.Progressbar(frame, maximum=100); self.progress.pack(fill="x", pady=6)
        self.status = tk.StringVar(value="Ready — use only on explicitly authorized targets.")
        ttk.Label(frame, textvariable=self.status).pack(anchor="w")
        self.log = tk.Text(frame, height=22, wrap="word", state="disabled")
        self.log.pack(fill="both", expand=True, pady=8)

    def _append(self, message):
        self.log.configure(state="normal"); self.log.insert("end", message + "\n")
        self.log.see("end"); self.log.configure(state="disabled")

    def inspect_payloads(self):
        self._append("PAYLOAD INSPECTOR — bundled low-sensitivity canaries only")
        for item in PayloadInspector.inventory():
            self._append(f"{item.index}. [{item.risk}] {item.family}: {item.value}")

    def show_history(self):
        self._append("SCAN HISTORY — newest first")
        for item in ScanHistory().list(limit=20):
            self._append(f"#{item['id']} {item['created_at']} {item['mode']} {item['target']} | requests={item['requests_sent']} findings={item['findings']}")

    def start(self):
        target = self.url.get().strip()
        if not target:
            messagebox.showerror("Target required", "Enter an authorized target URL."); return
        if not messagebox.askyesno("Authorization", "Do you own this target or have explicit written permission to test it?"):
            return
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("Scan running", "A scan is already running."); return
        self.control = ScanControl()
        self.progress["value"] = 0
        self.status.set("Initializing…")
        self._append("Scan started — response bodies are never displayed.")
        self.worker = threading.Thread(target=self._run, args=(target, self.output.get()), daemon=True)
        self.worker.start()

    def _run(self, target, output):
        try:
            scanner = AutoScanner(target, output=output, progress_callback=self.events.put, control=self.control)
            report = scanner.scan()
            ScanHistory().add(report)
            self.events.put({"event": "complete", "message": "Scan completed and saved."})
        except Exception as exc:
            self.events.put({"event": "error", "message": str(exc)})

    def pause(self):
        if self.control: self.control.pause(); self.status.set("Paused — no new requests while paused.")

    def resume(self):
        if self.control: self.control.resume(); self.status.set("Resuming…")

    def cancel(self):
        if self.control: self.control.cancel(); self.status.set("Cancellation requested.")

    def _drain(self):
        while True:
            try: event = self.events.get_nowait()
            except queue.Empty: break
            kind = event.get("event")
            if kind == "progress": self.progress["value"] = event.get("percent", 0)
            if kind == "stage": self.status.set(event.get("message", ""))
            if kind == "payload": self._append(f"Payload {event.get('payload_index')}/{event.get('payload_total')}: {event.get('payload')}")
            if kind == "request_start": self._append(f"{event.get('method', 'GET')} {event.get('url')} request #{event.get('request')}")
            if kind == "request_result": self._append(f"{event.get('method', 'GET')} HTTP {event.get('status')} · {event.get('response_bytes')} bytes")
            if kind == "finding": self._append(f"Finding: {event.get('parameter')} ({event.get('confidence')})")
            if kind == "complete": self.status.set("Completed successfully.")
            if kind == "error": self.status.set("Stopped: " + event.get("message", "error"))
        self.root.after(100, self._drain)


def main():
    app = InclusionGuardApp()
    app.root.mainloop()


if __name__ == "__main__":
    main()
