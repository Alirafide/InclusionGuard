"""Explicit opt-in JSON POST canary transport for authorized test environments."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class PostResult:
    status: int | None
    content_type: str
    response_bytes: int
    error: str = ""


class JsonPostProbe:
    """Send one bounded JSON POST only after a separate explicit opt-in.

    The caller must provide a JSON template containing the exact marker
    __INCLUSIONGUARD_PROBE__ in a value. No cookies/auth headers are accepted.
    """
    MARKER = "__INCLUSIONGUARD_PROBE__"

    def __init__(self, target: str, allow_post: bool = False, timeout: float = 5):
        if not allow_post:
            raise PermissionError("JSON POST scanning is disabled; pass the explicit allow_post=True opt-in.")
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Target must be an absolute HTTP(S) URL without credentials.")
        self.target = target
        self.origin = (parsed.scheme, parsed.hostname.lower(), parsed.port or (443 if parsed.scheme == "https" else 80))
        self.timeout = min(max(float(timeout), 1), 10)

    def send(self, template: dict, canary: str) -> PostResult:
        if not isinstance(template, dict):
            raise TypeError("JSON request template must be an object.")
        encoded = json.dumps(template, ensure_ascii=False)
        if encoded.count(self.MARKER) != 1:
            raise ValueError("JSON template must contain the probe marker exactly once.")
        # Limit test values to the built-in low-sensitivity host-identification canaries.
        allowed = {"../../../../../../../../etc/hostname", "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fhostname",
                   r"..\..\..\..\Windows\win.ini", "..%5c..%5c..%5cWindows%5cwin.ini"}
        if canary not in allowed:
            raise ValueError("Only built-in low-sensitivity canary values are accepted.")
        body = encoded.replace(self.MARKER, canary)
        req = urllib.request.Request(self.target, data=body.encode("utf-8"),
                                     headers={"Content-Type": "application/json", "Accept": "application/json,text/plain"},
                                     method="POST")
        opener = urllib.request.build_opener(urllib.request.HTTPHandler())
        try:
            with opener.open(req, timeout=self.timeout) as response:
                payload = response.read(256_000)
                return PostResult(response.status, response.headers.get("Content-Type", ""), len(payload))
        except urllib.error.HTTPError as exc:
            data = exc.read(256_000)
            return PostResult(exc.code, exc.headers.get("Content-Type", ""), len(data))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return PostResult(None, "", 0, type(exc).__name__)
