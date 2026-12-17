"""Explicit opt-in JSON POST canary transport for authorized test environments."""
from __future__ import annotations

import ipaddress
import json
import socket
import time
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
        r"..\..\..\..\Windows\win.ini",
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
        def replace_marker(value):
            if isinstance(value, dict):
                return {key: replace_marker(item) for key, item in value.items()}
            if isinstance(value, list):
                return [replace_marker(item) for item in value]
            return canary if value == self.MARKER else value
        body = json.dumps(replace_marker(template), ensure_ascii=False)
        if len(body.encode("utf-8")) > 65536:
            raise ValueError("JSON POST template exceeds the 64 KiB safety limit.")
        time.sleep(0.25)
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

def scan_json_template(target: str, template: dict, allow_post: bool = False) -> dict:
    """Run one baseline plus at most four built-in canaries; retain no response bodies."""
    from .detection import AdvancedDetectionEngine
    from .autoscan import AutoScanner
    probe = JsonPostProbe(target, allow_post=allow_post)
    parameter = probe.marker_path(template)
    baseline = probe.send(template, probe.BASELINE)
    results = [{"probe": "baseline", "status": baseline.status, "response_bytes": baseline.response_bytes}]
    detections = []
    for index, payload in enumerate(probe.CANARIES, 1):
        response = probe.send(template, payload)
        results.append({"probe": f"canary-{index}", "status": response.status,
                        "response_bytes": response.response_bytes, "error": response.error})
        if response.status is not None and 200 <= response.status < 300 and baseline.status is not None and 200 <= baseline.status < 300:
            detection = AdvancedDetectionEngine().analyze(response.body, baseline.body, response.content_type)
            if detection.detected:
                detections.append(detection)
    correlated = AdvancedDetectionEngine().correlate(detections)
    findings = []
    if correlated.detected and correlated.confidence >= 80:
        findings.append({"type": "LFI / Path Traversal (JSON POST)", "parameter": parameter,
                         "severity": correlated.severity, "confidence": correlated.confidence_label,
                         "confidence_score": correlated.confidence,
                         "evidence": list(correlated.rationale),
                         "response_bodies_stored": False})
    return {"target": AutoScanner._redact_url(target), "method": "POST", "content_type": "application/json",
            "requests_sent": len(results), "parameter": parameter, "results": results,
            "findings": findings,
            "notes": ["POST can change application state; use only on an authorized test endpoint.",
                      "Exactly one JSON marker field was tested using a baseline and up to four built-in canaries.",
                      "No cookies or authorization headers were supplied; response bodies were not stored."]}


def main(argv=None):
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser(prog="inclusionguard-post-json",
        description="Explicit opt-in, bounded JSON POST canary checks for authorized targets.")
    parser.add_argument("--url", required=True)
    parser.add_argument("--template", required=True, help="JSON object file with one value equal to __INCLUSIONGUARD_PROBE__")
    parser.add_argument("--allow-post", action="store_true", help="Explicitly permit POST requests (may change server state)")
    args = parser.parse_args(argv)
    if not args.allow_post:
        parser.error("--allow-post is required; POST scanning is disabled by default")
    answer = input("Confirm ownership/authorization AND that POST requests are permitted for this endpoint? [y/N]: ").strip().lower()
    if answer not in {"y", "yes"}:
        print("Authorization not confirmed; no POST requests sent.")
        return 2
    template = json.loads(Path(args.template).read_text(encoding="utf-8"))
    from .history import ScanHistory
    history = ScanHistory()
    scan_id = history.create(args.url, "json-post")
    result = scan_json_template(args.url, template, allow_post=True)
    history.finish(scan_id, {"requests_sent": result["requests_sent"],
        "findings": len(result["findings"]), "report": "stdout"})
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
