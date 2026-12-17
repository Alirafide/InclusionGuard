"""Explicit opt-in JSON POST canary transport for authorized test environments."""
from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field


@dataclass(frozen=True)
class PostResult:
    status: int | None
    content_type: str
    response_bytes: int
    error: str = ""
    body: bytes = field(default=b"", repr=False, compare=False)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class JsonPostProbe:
    """Send a bounded JSON POST only after a separate explicit opt-in.

    The caller supplies a JSON object with one value exactly equal to
    __INCLUSIONGUARD_PROBE__. Authentication headers/cookies are not accepted.
    """
    MARKER = "__INCLUSIONGUARD_PROBE__"
    BASELINE = "IG_BASELINE"
    CANARIES = (
        "../../../../../../../../etc/hostname",
        "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fhostname",
        r"..\\..\\..\\..\\Windows\\win.ini",
        "..%5c..%5c..%5cWindows%5cwin.ini",
    )

    def __init__(self, target: str, allow_post: bool = False, timeout: float = 5):
        if not allow_post:
            raise PermissionError("JSON POST scanning is disabled; pass the explicit allow_post=True opt-in.")
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Target must be an absolute HTTP(S) URL without credentials.")
        self.target = target
        self.origin = (parsed.scheme, parsed.hostname.lower(), parsed.port or (443 if parsed.scheme == "https" else 80))
        self.timeout = min(max(float(timeout), 1), 10)
        try:
            addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, None, type=socket.SOCK_STREAM)}
        except OSError as exc:
            raise ValueError(f"Could not resolve POST target: {type(exc).__name__}") from exc
        for raw in addresses:
            address = ipaddress.ip_address(raw.split("%", 1)[0])
            if parsed.hostname.lower() in {"localhost", "localhost.localdomain"} and address.is_loopback:
                continue
            if not address.is_global:
                raise PermissionError("POST target resolves to a non-public address; only public targets and localhost labs are allowed.")

    @staticmethod
    def marker_path(template: dict) -> str:
        found = []
        def walk(value, prefix=""):
            if isinstance(value, dict):
                for key, item in value.items():
                    walk(item, f"{prefix}.{key}" if prefix else str(key))
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    walk(item, f"{prefix}[{index}]")
            elif value == JsonPostProbe.MARKER:
                found.append(prefix)
        walk(template)
        if len(found) != 1:
            raise ValueError("JSON template must contain the probe marker exactly once.")
        return found[0]

    def send(self, template: dict, canary: str) -> PostResult:
        if not isinstance(template, dict):
            raise TypeError("JSON request template must be an object.")
        self.marker_path(template)
        if canary not in self.CANARIES and canary != self.BASELINE:
            raise ValueError("Only built-in low-sensitivity canaries or the internal baseline token are accepted.")
        encoded = json.dumps(template, ensure_ascii=False)
        body = encoded.replace(json.dumps(self.MARKER), json.dumps(canary))
        req = urllib.request.Request(self.target, data=body.encode("utf-8"),
                                     headers={"Content-Type": "application/json", "Accept": "application/json,text/plain"},
                                     method="POST")
        opener = urllib.request.build_opener(urllib.request.HTTPHandler(), _NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout) as response:
                payload = response.read(256_000)
                return PostResult(response.status, response.headers.get("Content-Type", ""), len(payload), body=payload)
        except urllib.error.HTTPError as exc:
            data = exc.read(256_000)
            return PostResult(exc.code, exc.headers.get("Content-Type", ""), len(data), body=data)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return PostResult(None, "", 0, type(exc).__name__)
