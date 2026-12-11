#!/usr/bin/env python3
"""Loopback-only simulated vulnerable CTF lab for InclusionGuard smoke tests.

This demo does not read the host filesystem. It maps two hard-coded strings to
fake challenge responses and binds only to 127.0.0.1.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
PORT = 8765
FAKE_PASSWD = (
    b"root:x:0:0:root:/root:/bin/bash\n"
    b"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
)
DEMO_FLAG = b"flag{inclusionguard_demo_only}"


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "InclusionGuardDemo/1.0"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/":
            body = b"""<!doctype html><html><body>
            <h1>InclusionGuard local demo</h1>
            <img src='/download?filename=sample.jpg' alt='demo'>
            </body></html>"""
            self._send(200, "text/html; charset=utf-8", body)
            return

        if parsed.path == "/download":
            value = parse_qs(parsed.query, keep_blank_values=True).get("filename", [""])[0]
            decoded = value.replace("%2f", "/").replace("%2F", "/")
            if decoded == "../../../etc/passwd" or decoded == "/etc/passwd":
                self._send(200, "text/plain; charset=utf-8", FAKE_PASSWD)
                return
            if "flag.txt" in decoded:
                self._send(200, "text/plain; charset=utf-8", DEMO_FLAG)
                return
            self._send(404, "text/plain; charset=utf-8", b"No demo file matched.\n")
            return

        self._send(404, "text/plain; charset=utf-8", b"Not found.\n")

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        print("[demo] " + fmt % args)


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), DemoHandler)
    print(f"InclusionGuard simulated CTF lab: http://{HOST}:{PORT}/")
    print("Loopback-only. This demo uses in-memory fixtures, not your filesystem.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping demo lab.")
    finally:
        server.server_close()
