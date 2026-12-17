"""Explicit JSON-body POST canary checks for an already validated AutoScanner."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from copy import deepcopy

from .autoscan import LFI_PAYLOADS, MAX_BODY, USER_AGENT
from .advanced import AdvancedDetectionEngine, correlate_evidence


def _replace_json_path(document: dict, path: str, value: str) -> dict:
    parts = [part for part in path.split(".") if part]
    if not parts or len(parts) > 12:
        raise ValueError("JSON key path must contain 1-12 dot-separated object keys.")
    result = deepcopy(document)
    current = result
    for key in parts[:-1]:
        if key not in current or not isinstance(current[key], dict):
            raise ValueError("JSON key path must reference an existing object.")
        current = current[key]
    if parts[-1] not in current or isinstance(current[parts[-1]], (dict, list)):
        raise ValueError("JSON key path must reference an existing scalar value.")
    current[parts[-1]] = value
    return result


def scan_json_post(scanner, document: dict, key_path: str, *, baseline: bytes = b"") -> list[dict]:
    """Send only bounded same-origin JSON POST requests and retain fingerprints, not bodies."""
    if not isinstance(document, dict):
        raise ValueError("POST JSON input must be an object.")
    if not scanner._in_scope(scanner.base):
        raise ValueError("POST endpoint is outside the validated same-origin scope.")
    scanner._check_dns_scope(scanner.origin[1])
    engine = AdvancedDetectionEngine()
    evidence = []
    for index, payload in enumerate(LFI_PAYLOADS, 1):
        if scanner.requests >= scanner.max_requests:
            break
        scanner._check_dns_scope(scanner.origin[1])
        if getattr(scanner, "control", None):
            scanner.control.wait_if_paused()
        body = json.dumps(_replace_json_path(document, key_path, payload)).encode("utf-8")
        scanner.requests += 1
        number = scanner.requests
        scanner._emit("payload", "Sending JSON-body low-sensitivity canary", method="POST",
                      payload_index=index, payload_total=len(LFI_PAYLOADS), payload=payload, request=number)
        scanner._emit("request_start", "Sending same-origin JSON POST", method="POST",
                      url=scanner._redact_url(scanner.base), request=number)
        request = urllib.request.Request(scanner.base, data=body, method="POST", headers={
            "User-Agent": USER_AGENT, "Accept": "application/json,text/plain,*/*;q=0.2",
            "Content-Type": "application/json",
        })
        time.sleep(scanner.delay)
        try:
            with scanner._opener.open(request, timeout=scanner.timeout) as response:
                status, ctype, response_body = response.status, response.headers.get("Content-Type", ""), response.read(MAX_BODY)
        except urllib.error.HTTPError as exc:
            status, ctype = exc.code, exc.headers.get("Content-Type", "")
            response_body = exc.read(MAX_BODY)
        except (urllib.error.URLError, TimeoutError, OSError):
            status, ctype, response_body = None, "", b""
        scanner._emit("request_result", "POST response received" if status else "No HTTP response",
                      method="POST", request=number, status=status, content_type=ctype,
                      response_bytes=len(response_body))
        item = engine.inspect(response_body, baseline, ctype, str(index), status)
        if item:
            evidence.append(item)
    correlation = correlate_evidence(evidence)
    if not correlation.confirmed:
        return []
    return [{
        "type": "LFI / Path Traversal (JSON POST)",
        "severity": "High" if correlation.confidence_label == "High" else "Medium",
        "confidence": correlation.confidence_label,
        "confidence_score": correlation.confidence_score,
        "parameter": key_path,
        "payload_label": "two corroborated low-sensitivity JSON POST canaries",
        "status_code": evidence[-1].status_code,
        "evidence": correlation.rationale + " Response body was not stored.",
        "remediation": "Validate JSON fields server-side, canonicalize file paths, enforce allowlisted roots, and run with least privilege.",
        "url": scanner._redact_url(scanner.base),
    }]
