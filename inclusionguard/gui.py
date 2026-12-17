"""Optional Tkinter desktop front-end for the existing command-line scanner."""
from __future__ import annotations

import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox


class InclusionGuardGUI:
    def __init__(self, root=None):
        self.root = root or tk.Tk()
        self.root.title("InclusionGuard 3.0.0")
        self.root.geometry("900x620")
        self.process = None
        self.events = queue.Queue()
        self._build()
        self.root.after(100, self._drain)

    def _build(self):
        frame = ttk.Frame(self.root, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="INCLUSIONGUARD", font=("TkDefaultFont", 20, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Authorized LFI / Path Traversal Assessment").pack(anchor="w", pady=(0, 12))
        row = ttk.Frame(frame); row.pack(fill="x")
        self.target = tk.StringVar()
        ttk.Entry(row, textvariable=self.target).pack(side="left", fill="x", expand=True)
        self.output = tk.StringVar(value="inclusionguard-report.html")
        ttk.Entry(frame, textvariable=self.output).pack(fill="x", pady=6)
        ttk.Button(frame, text="Choose report", command=self._choose).pack(anchor="e")
        controls = ttk.Frame(frame); controls.pack(fill="x", pady=8)
        ttk.Button(controls, text="Start authorized scan", command=self.start).pack(side="left")
        ttk.Button(controls, text="Stop", command=self.stop).pack(side="left", padx=8)
        self.progress = tk.IntVar(value=0)
        ttk.Progressbar(frame, maximum=100, variable=self.progress).pack(fill="x", pady=8)
        self.status = ttk.Label(frame, text="Idle — confirm authorization before scanning.")
        self.status.pack(anchor="w")
        self.log = tk.Text(frame, height=24, wrap="word", state="disabled")
        self.log.pack(fill="both", expand=True, pady=8)

    def _choose(self):
        path = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML", "*.html"), ("JSON", "*.json"), ("SARIF", "*.sarif")])
        if path: self.output.set(path)

    def start(self):
        if self.process and self.process.poll() is None:
            messagebox.showinfo("Scan running", "A scan is already running."); return
        target = self.target.get().strip()
        if not target.startswith(("http://", "https://")):
            messagebox.showerror("Invalid target", "Enter an absolute HTTP(S) URL."); return
        if not messagebox.askyesno("Authorization", "I own this target or have explicit written permission to test it. Continue?"):
            return
        command = [sys.executable, "-m", "inclusionguard", "--url", target, "--output", self.output.get()]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.process.stdin.write("y\n"); self.process.stdin.flush(); self.process.stdin.close()
        threading.Thread(target=self._reader, daemon=True).start()
        self.status.configure(text="Scanning…")

    def _reader(self):
        for line in self.process.stdout:
            self.events.put(line.rstrip())
        self.process.wait()
        self.events.put(f"[GUI] Process finished with exit code {self.process.returncode}")

    def _drain(self):
        try:
            while True:
                line = self.events.get_nowait()
                self.log.configure(state="normal"); self.log.insert("end", line + "\n"); self.log.see("end"); self.log.configure(state="disabled")
                if "[PROGRESS]" in line:
                    try: self.progress.set(int(line.rsplit("%", 1)[0].split()[-1]))
                    except (ValueError, IndexError): pass
                if "COMPLETE" in line: self.status.configure(text="Scan completed.")
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self.status.configure(text="Stop requested; child process terminated.")

    def run(self):
        self.root.mainloop()


def main():
    InclusionGuardGUI().run()


if __name__ == "__main__":
    main()
