from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable

from . import __version__
from .detection import AdvancedDetectionEngine
from .plugins import PluginManager
from .wordlists import load_lfi_payloads, load_wordlist

USER_AGENT = f"InclusionGuard/{__version__} (+authorized, non-destructive assessment)"
MAX_BODY = 750_000
LFI_PAYLOADS = load_lfi_payloads()
LFI_MARKERS = ("localhost", "[fonts]", "for 16-bit app support")
PARAMETER_WORDS = tuple(load_wordlist("parameters"))
SKIP_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js", ".ico", ".woff", ".woff2", ".pdf", ".zip")


class ScopeError(ValueError):
    """Raised when a target resolves outside the permitted public/local-lab scope."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[tuple[str, list[str]]] = []
        self._action: str | None = None
        self._method = "get"
        self._names: list[str] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {"a", "area"} and attrs.get("href"):
            self.links.append(attrs["href"])

        # File and document handlers frequently expose parameterized routes in
        # resource attributes rather than in ordinary anchor links.
        resource_attributes = {
            "img": ("src",),
            "iframe": ("src",),
            "frame": ("src",),
            "source": ("src",),
            "script": ("src",),
            "link": ("href",),
            "video": ("src", "poster"),
            "audio": ("src",),
            "object": ("data",),
            "embed": ("src",),
        }
        for attribute in resource_attributes.get(tag, ()):
            value = attrs.get(attribute)
            if value:
                self.links.append(value)

        if tag == "img" and attrs.get("srcset"):
            for candidate in attrs["srcset"].split(","):
                value = candidate.strip().split()
                if value:
                    self.links.append(value[0])

        if tag == "form":
            self._action = attrs.get("action") or ""
            self._method = (attrs.get("method") or "get").lower()
            self._names = []
        elif self._action is not None and tag in {"input", "select", "textarea", "button"} and attrs.get("name"):
            self._names.append(attrs["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self._action is not None:
            if self._method == "get":
                self.forms.append((self._action, list(self._names)))
            self._action, self._method, self._names = None, "get", []


@dataclass
class Finding:
    type: str
    severity: str
    confidence: str
    url: str
    parameter: str
    payload_label: str
    status_code: int | None
    evidence: str
    remediation: str
    confidence_score: int = 0
    evidence_correlation: str = ""


@dataclass
class AutoReport:
    target: str
    mode: str
    started_at: str
    finished_at: str = ""
    pages_discovered: int = 0
    parameters_discovered: int = 0
    requests_sent: int = 0
    parameter_candidates: int = 0
    parameters_tested: int = 0
    tested_parameter_names: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_sarif(self) -> str:
        """Render a SARIF 2.1.0 report without including raw response content."""
        results = []
        for finding in self.findings:
            fingerprint_source = "|".join((finding.type, finding.url, finding.parameter))
            level = "error" if finding.confidence.lower() == "high" else "warning"
            results.append({
                "ruleId": "IG-LFI-001",
                "ruleIndex": 0,
                "level": level,
                "message": {
                    "text": f"Corroborated low-sensitivity file canary evidence was observed in parameter '{finding.parameter}'."
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.url}
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": hashlib.sha256(
                        fingerprint_source.encode("utf-8")
                    ).hexdigest()
                },
                "properties": {
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "confidenceScore": finding.confidence_score,
                    "evidenceCorrelation": finding.evidence_correlation,
                    "parameter": finding.parameter,
                    "httpStatus": finding.status_code,
                    "probe": finding.payload_label,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                },
            })
        document = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "InclusionGuard",
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/Sp2ceT0ch/InclusionGuard",
                        "rules": [{
                            "id": "IG-LFI-001",
                            "name": "LocalFileInclusion",
                            "shortDescription": {
                                "text": "Corroborated local file inclusion or path traversal canary."
                            },
                            "helpUri": "https://owasp.org/www-project-web-security-testing-guide/",
                            "defaultConfiguration": {"level": "warning"},
                        }],
                    }
                },
                "results": results,
                "properties": {
                    "target": self.target,
                    "mode": self.mode,
                    "pagesDiscovered": self.pages_discovered,
                    "parametersDiscovered": self.parameters_discovered,
                    "parameterCandidates": self.parameter_candidates,
                    "parametersTested": self.parameters_tested,
                    "requestsSent": self.requests_sent,
                    "testedParameterNames": self.tested_parameter_names,
                    "notes": self.notes,
                },
            }],
        }
        return json.dumps(document, indent=2, ensure_ascii=False)

    def to_html(self):
        rows = []
        for f in self.findings:
            values = (f.type, f.severity, f.confidence, f.confidence_score, f.evidence_correlation, f.url, f.parameter, f.payload_label,
                      f.status_code, f.evidence, f.remediation)
            rows.append("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in values) + "</tr>")
        if not rows:
            rows.append('<tr><td colspan="11">No verified canary findings.</td></tr>')
        notes = "".join(f"<li>{html.escape(n)}</li>" for n in self.notes)
        tested_names = html.escape(", ".join(self.tested_parameter_names) or "None")
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>InclusionGuard Report</title><style>
body{{font:15px/1.55 system-ui,sans-serif;margin:2rem;background:#f4f6fa;color:#172033}}main{{max-width:1200px;margin:auto}}header,.card{{background:#fff;padding:1.3rem;border-radius:12px;margin:1rem 0;box-shadow:0 2px 12px #17203312}}.muted{{color:#667085}}.stats{{display:flex;gap:1rem;flex-wrap:wrap}}.stats div{{background:#eef3fb;padding:.8rem 1rem;border-radius:8px}}table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{padding:.7rem;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#edf2f8}}.tablewrap{{overflow:auto}}</style></head><body><main>
<header><h1>InclusionGuard</h1><div class="muted">Automated Web Security Assessment · {html.escape(self.started_at)}</div><p><b>Target:</b> {html.escape(self.target)}</p><p><b>Mode:</b> {html.escape(self.mode.upper())}</p></header>
<section class="card stats"><div><b>{self.pages_discovered}</b><br>Pages</div><div><b>{self.parameters_discovered}</b><br>Observed parameters</div><div><b>{self.parameter_candidates}</b><br>Candidate names</div><div><b>{self.parameters_tested}</b><br>Parameter tests</div><div><b>{self.requests_sent}</b><br>Requests</div><div><b>{len(self.findings)}</b><br>Findings</div></section>
<section class="card"><h2>Coverage</h2><p><b>Observed parameters:</b> {self.parameters_discovered} · <b>Candidate names:</b> {self.parameter_candidates} · <b>Parameter tests:</b> {self.parameters_tested}</p><p><b>Names tested:</b> {tested_names}</p></section>
<section class="card"><h2>Findings</h2><div class="tablewrap"><table><thead><tr><th>Type</th><th>Severity</th><th>Confidence</th><th>Score</th><th>Correlation</th><th>URL</th><th>Parameter</th><th>Probe</th><th>HTTP</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<section class="card"><h2>Scope & Notes</h2><ul>{notes}</ul><p class="muted">Generated by InclusionGuard {__version__}. A negative result does not prove that the target is secure.</p></section></main></body></html>"""


class AutoScanner:
    def __init__(self, url: str, mode: str = "lfi", output: str | Path = "inclusionguard-report.json", progress_callback: Callable[[dict[str, object]], None] | None = None, control=None):
        # Attach the observer before validation so the live monitor can show
        # setup work (URL parsing and target-scope validation) as it happens.
        self.progress_callback = progress_callback
        self.control = control
        self.detection_engine = AdvancedDetectionEngine()
        self.plugin_manager = PluginManager()
        self.progress = 0
        self._completed_probes = 0
        self._planned_probes = 0
        self._emit("stage", "Validating target URL", stage="validation")
        try:
            p = urllib.parse.urlsplit(url)
            port = p.port
        except ValueError as exc:
            raise ValueError(f"Invalid --url: {exc}") from exc
        if p.scheme.lower() not in {"http", "https"} or not p.hostname or p.username or p.password:
            raise ValueError("--url must be an absolute http(s) URL without embedded credentials")
        if mode not in {"lfi", "rfi"}:
            raise ValueError("mode must be lfi or rfi")
        self.origin = (p.scheme.lower(), p.hostname.lower().rstrip("."), port or (443 if p.scheme.lower() == "https" else 80))
        self.base = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))
        self.mode, self.output = mode, Path(output)
        self.requests, self.max_requests, self.max_pages = 0, 100, 12
        self.delay, self.timeout = 0.35, 8
        self._baseline: dict[str, bytes] = {}
        self._path_markers: dict[str, list[tuple[int, str]]] = {}
        self._explicit_marker_specs = self._extract_fuzz_markers(self.base)
        self.explicit_fuzz = bool(self._explicit_marker_specs)
        self._opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        self._emit("stage", "Checking DNS resolution and target scope", stage="scope")
        self._check_dns_scope(self.origin[1])
        self._emit("stage", "Target validation and scope checks passed", stage="ready")

    def _emit(self, event: str, message: str = "", **details) -> None:
        """Send structured, body-free telemetry to plugins and the live observer."""
        payload = {"event": event, "message": message, **details}
        self.plugin_manager.emit(payload)
        if self.progress_callback is not None:
            self.progress_callback(payload)

    def _set_progress(self, value: float, message: str = "") -> None:
        """Publish monotonic progress; 100% is reserved for a saved final report."""
        value = max(self.progress, min(100, int(value)))
        if value != self.progress:
            self.progress = value
            self._emit("progress", message, percent=value, requests=self.requests)

    def _check_dns_scope(self, host: str):
        try:
            addresses = {item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve target hostname: {exc}") from exc
        for raw in addresses:
            ip = ipaddress.ip_address(raw.split("%", 1)[0])
            if host.lower() in {"localhost", "localhost.localdomain"} and ip.is_loopback:
                continue
            if not ip.is_global:
                raise ScopeError(f"Target resolves to a non-public address ({ip}); internal targets are blocked.")

    def _in_scope(self, url: str) -> bool:
        try:
            p = urllib.parse.urlsplit(url)
            if not p.hostname or p.username or p.password:
                return False
            port = p.port or (443 if p.scheme.lower() == "https" else 80)
        except ValueError:
            return False
        return (p.scheme.lower(), p.hostname.lower().rstrip("."), port) == self.origin

    def _request(self, url: str):
        if self.control is not None:
            self.control.checkpoint()
        if not self._in_scope(url):
            raise ScopeError(f"Blocked out-of-scope URL: {url}")
        self._check_dns_scope(self.origin[1])
        safe_url = self._redact_url(url)
        if self.requests >= self.max_requests:
            self._emit("request_skipped", "Request budget exhausted", url=safe_url)
            return None, "", b""
        time.sleep(self.delay)
        if self.control is not None:
            self.control.checkpoint()
        self.requests += 1
        request_number = self.requests
        self._emit("request_start", "Sending same-origin GET request", url=safe_url, request=request_number)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain,*/*;q=0.2"})
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
                body = response.read(MAX_BODY)
                result = (response.status, response.headers.get("Content-Type", ""), body)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(MAX_BODY)
            except OSError:
                body = b""
            result = (exc.code, exc.headers.get("Content-Type", ""), body)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            result = (None, "", b"")
            self._emit("request_error", "Network request failed", request=request_number, error=type(exc).__name__)
        self._emit(
            "request_result",
            "Response received" if result[0] is not None else "No HTTP response",
            request=request_number,
            status=result[0],
            content_type=result[1],
            response_bytes=len(result[2]),
        )
        return result

    def _join(self, href: str, current: str) -> str | None:
        candidate = urllib.parse.urljoin(current, href)
        if not self._in_scope(candidate):
            return None
        p = urllib.parse.urlsplit(candidate)
        if p.path.lower().endswith(SKIP_EXTENSIONS):
            return None
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))

    @staticmethod
    def _set_param(url: str, name: str, value: str) -> str:
        """Replace only the first matching query value and preserve duplicate keys."""
        p = urllib.parse.urlsplit(url)
        pairs = []
        replaced = False
        for key, old_value in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            if key == name and not replaced:
                pairs.append((key, value))
                replaced = True
            else:
                pairs.append((key, old_value))
        if not replaced:
            pairs.append((name, value))
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", urllib.parse.urlencode(pairs), ""))

    @staticmethod
    def _set_query_marker(url: str, name: str, value: str) -> str:
        """Replace exactly one explicit query fuzz marker, preserving sibling values."""
        p = urllib.parse.urlsplit(url)
        pairs = []
        replaced = False
        for key, old_value in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            if key == name and old_value.lower() == "fuzz" and not replaced:
                pairs.append((key, value))
                replaced = True
            else:
                pairs.append((key, old_value))
        if not replaced:
            raise ValueError(f"No {name}=fuzz-style query marker found for the selected parameter")
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", urllib.parse.urlencode(pairs), ""))

    @staticmethod
    def _extract_fuzz_markers(url: str) -> list[tuple[str, int | str, str]]:
        """Return explicit path/query parameter markers whose value is exactly 'fuzz'."""
        p = urllib.parse.urlsplit(url)
        markers: list[tuple[str, int | str, str]] = []
        for index, segment in enumerate(p.path.split("/")):
            if "=" not in segment:
                continue
            raw_name, raw_value = segment.split("=", 1)
            name, value = urllib.parse.unquote(raw_name), urllib.parse.unquote(raw_value)
            if name and value.lower() == "fuzz":
                markers.append(("path", index, name))
        for name, value in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            if name and value.lower() == "fuzz":
                markers.append(("query", name, name))
        return markers

    @staticmethod
    def _path_markers_for(url: str) -> list[tuple[int, str]]:
        p = urllib.parse.urlsplit(url)
        found: list[tuple[int, str]] = []
        for index, segment in enumerate(p.path.split("/")):
            if "=" not in segment:
                continue
            raw_name, raw_value = segment.split("=", 1)
            name, value = urllib.parse.unquote(raw_name), urllib.parse.unquote(raw_value)
            if name and value.lower() == "fuzz":
                found.append((index, name))
        return found

    @staticmethod
    def _set_path_param(url: str, name: str, value: str) -> str:
        p = urllib.parse.urlsplit(url)
        segments = p.path.split("/")
        for index, segment in enumerate(segments):
            if "=" not in segment:
                continue
            raw_name, raw_value = segment.split("=", 1)
            if urllib.parse.unquote(raw_name) == name and urllib.parse.unquote(raw_value).lower() == "fuzz":
                segments[index] = raw_name + "=" + urllib.parse.quote(value, safe="")
                return urllib.parse.urlunsplit((p.scheme, p.netloc, "/".join(segments), p.query, ""))
        raise ValueError(f"No {name}=fuzz-style path marker found for the selected parameter")

    def _parameter_url(self, endpoint: str, name: str, value: str, marker_kind: str | None = None) -> str:
        if marker_kind == "path":
            return self._set_path_param(endpoint, name, value)
        if marker_kind == "query":
            return self._set_query_marker(endpoint, name, value)
        if any(marker_name == name for _, marker_name in self._path_markers_for(endpoint)):
            return self._set_path_param(endpoint, name, value)
        return self._set_param(endpoint, name, value)

    def discover(self):
        self._emit("stage", "Discovering same-origin pages, resources, and parameter names", stage="discovery")
        queue, seen, endpoints = [self.base], set(), {}
        # GET form fields belong to the form's action URL, not to the page
        # containing the form. Keep them until that endpoint is visited; also
        # merge them into endpoints that were discovered earlier in the crawl.
        discovered_form_params: dict[str, set[str]] = {}
        while queue and len(seen) < self.max_pages and self.requests < self.max_requests:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            self._emit("page", "Inspecting discovered page", url=self._redact_url(current), page=len(seen), page_limit=self.max_pages)
            status, ctype, body = self._request(current)
            self._set_progress(5 + 24 * len(seen) / self.max_pages, "Discovery")
            if status is None:
                continue
            self._baseline[current] = body
            names = {k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(current).query, keep_blank_values=True)}
            names.update(discovered_form_params.pop(current, set()))
            path_markers = self._path_markers_for(current)
            if path_markers:
                self._path_markers[current] = path_markers
                names.update(name for _, name in path_markers)
            if "html" in ctype.lower() or body.lstrip().lower().startswith((b"<!doctype html", b"<html")):
                parser = _PageParser()
                try:
                    parser.feed(body.decode("utf-8", "replace"))
                except Exception:
                    parser = _PageParser()
                for href in parser.links:
                    link = self._join(href, current)
                    if link and link not in seen and link not in queue:
                        queue.append(link)
                for action, form_names in parser.forms:
                    form_url = self._join(action, current)
                    if form_url:
                        if form_url == current:
                            names.update(form_names)
                        elif form_url in endpoints:
                            endpoints[form_url].update(form_names)
                            self._emit(
                                "discovery_result",
                                "GET form fields added to an already discovered endpoint",
                                url=self._redact_url(form_url),
                                parameters=sorted(endpoints[form_url]),
                            )
                        else:
                            discovered_form_params.setdefault(form_url, set()).update(form_names)
                        if form_url not in seen and form_url not in queue:
                            queue.append(form_url)
            if status < 400:
                endpoints[current] = names
                self._emit("discovery_result", "Page added to scan scope", url=self._redact_url(current), parameters=sorted(names))
        self._emit("discovery_complete", "Discovery phase completed", pages=len(endpoints), requests=self.requests)
        return endpoints

    @staticmethod
    def _is_sensitive_parameter(name: str) -> bool:
        normalized = urllib.parse.unquote(name).strip().lower().replace("-", "_")
        exact = {
            "token", "access_token", "accesstoken", "refresh_token", "refreshtoken", "id_token", "idtoken", "secret",
            "client_secret", "clientsecret", "password", "passwd", "pwd", "api_key", "apikey",
            "access_key", "session", "sessionid", "session_id", "auth",
            "authorization", "credential", "credentials", "signature", "sig", "jwt",
        }
        return (
            normalized in exact
            or normalized.endswith(("_token", "_secret", "_password", "_passwd", "_key", "_session", "_credential", "_signature"))
        )

    @classmethod
    def _redact_url(cls, url: str) -> str:
        """Mask credential-like values in report URLs while leaving request URLs intact."""
        parsed = urllib.parse.urlsplit(url)
        path_segments = parsed.path.split("/")
        for index, segment in enumerate(path_segments):
            if "=" in segment:
                raw_name, _raw_value = segment.split("=", 1)
                if cls._is_sensitive_parameter(raw_name):
                    path_segments[index] = raw_name + "=" + urllib.parse.quote("[REDACTED]", safe="")
            elif cls._is_sensitive_parameter(segment) and index + 1 < len(path_segments):
                # Also cover REST-style path parameters such as /token/<value>.
                path_segments[index + 1] = urllib.parse.quote("[REDACTED]", safe="")
        query = []
        for name, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            query.append((name, "[REDACTED]" if cls._is_sensitive_parameter(name) else value))
        # Strip URL userinfo entirely; it must never appear in terminal output
        # or generated reports, including when validation later rejects it.
        safe_netloc = parsed.netloc.rsplit("@", 1)[-1]
        return urllib.parse.urlunsplit((
            parsed.scheme,
            safe_netloc,
            "/".join(path_segments),
            urllib.parse.urlencode(query, doseq=True),
            "",
        ))

    @staticmethod
    def _candidate_names(observed: set[str] | list[str]) -> list[str]:
        """Return observed names first, then the built-in candidate inventory."""
        result: list[str] = []
        for name in sorted(observed) + list(PARAMETER_WORDS):
            name = str(name).strip()
            if (
                name
                and len(name) <= 64
                and not AutoScanner._is_sensitive_parameter(name)
                and name.lower() not in {"submit", "csrf"}
                and name not in result
            ):
                result.append(name)
        return result

    @staticmethod
    def _response_indicator(body: bytes, baseline: bytes, content_type: str) -> tuple[str, str] | None:
        """Classify only repeatable, low-sensitivity canary-shaped response evidence."""
        result = AdvancedDetectionEngine().analyze(body, baseline, content_type)
        if not result.detected or not result.evidence:
            return None
        return result.evidence[0].indicator, result.confidence_label

    def scan(self):
        # Emit the initial state explicitly: monotonic setters intentionally do
        # not re-emit an unchanged value, while the monitor contract starts at 0.
        self._emit("progress", "Scan initialized", percent=0, requests=self.requests)
        self._emit("stage", "Starting bounded authorized scan", stage="initialization", target=self._redact_url(self.base), mode=self.mode)
        report = AutoReport(self._redact_url(self.base), self.mode, datetime.now(timezone.utc).isoformat())
        report.notes.extend([
            "Authorization is required: run only against systems you own or have explicit permission to test.",
            "Explicit fuzz markers accept any parameter name using /<parameter>=fuzz or ?<parameter>=fuzz.",
            "Same-origin GET requests only; forms are discovered but never submitted and redirects are not followed.",
            "Credential-like values in query and path parameters are redacted from reports; actual request values are not changed.",
            "Automatic discovery covers URL query fields, same-origin navigation and embedded file/resource references, and GET-form field names.",
            "POST/JSON bodies, cookies, authorization headers, JavaScript-only routes, and authenticated workflows are outside automatic discovery coverage.",
            "LFI probes use low-sensitivity OS-identification canaries only.",
            "No password databases, private keys, application secrets, cloud metadata, log poisoning, file writes, or code execution are attempted.",
        ])
        endpoints = self.discover()
        self._set_progress(30, "Discovery complete")
        report.pages_discovered = len(endpoints)
        self._emit("info", "Discovery summary", pages=len(endpoints), requests=self.requests)

        observed = {name for names in endpoints.values() for name in names if name}
        report.parameters_discovered = len(observed)

        if self.explicit_fuzz:
            marker_names = ", ".join(str(spec[2]) for spec in self._explicit_marker_specs)
            selected_names = {str(spec[2]) for spec in self._explicit_marker_specs}
            report.notes.append(
                f"Explicit fuzz marker detected for: {marker_names}. Only those exact marker locations are tested."
            )
            report.parameter_candidates = len(selected_names)
        else:
            all_candidates = self._candidate_names(observed)
            report.parameter_candidates = len(all_candidates)

        def test_parameter(endpoint: str, param: str, marker_kind: str | None = None) -> bool:
            pending: tuple[str, bytes, str, object] | None = None
            self._emit("parameter_start", "Testing parameter", parameter=param, endpoint=self._redact_url(endpoint), marker_kind=marker_kind or "discovered")
            for index, payload in enumerate(LFI_PAYLOADS):
                if self.control is not None:
                    self.control.checkpoint()
                if self.requests >= self.max_requests:
                    return False
                probe_url = self._parameter_url(endpoint, param, payload, marker_kind)
                self._emit("payload", "Executing built-in low-sensitivity canary", parameter=param, payload_index=index + 1, payload_total=len(LFI_PAYLOADS), payload=payload)

                status, ctype, body = self._request(probe_url)
                self._completed_probes += 1
                if self._planned_probes:
                    self._set_progress(30 + 65 * self._completed_probes / self._planned_probes, "LFI canary assessment")
                if status is None or not 200 <= status < 300:
                    pending = None
                    continue
                detection = self.detection_engine.analyze(body, self._baseline.get(endpoint, b""), ctype)
                signal = (detection.evidence[0].indicator, detection.confidence_label) if detection.detected and detection.evidence else None
                if signal is None:
                    self._emit("analysis", "Response compared against baseline", parameter=param, payload_index=index + 1, indicator=None, confidence=None)
                    pending = None
                    continue
                indicator, confidence = signal
                normalized = body.strip()
                if pending and pending[0] == indicator and pending[1] == normalized:
                    correlated = self.detection_engine.correlate([pending[3], detection])
                    confidence = correlated.confidence_label
                    report.findings.append(Finding(
                        "LFI / Path Traversal",
                        "High",
                        confidence,
                        self._redact_url(self._parameter_url(endpoint, param, "[REDACTED_CANARY]", marker_kind)),
                        param,
                        f"low-sensitivity canary variants {pending[2]} and {index + 1}",
                        status,
                        f"Two distinct traversal representations returned the same canary-shaped evidence ({indicator!r}); response body was not stored.",
                        "Avoid passing user-controlled paths to file APIs. Canonicalize paths, enforce an allowlisted base directory, reject traversal after decoding, and run with least privilege.",
                        correlated.confidence, "; ".join(correlated.rationale),
                    ))
                    self._emit("finding", "Corroborated canary evidence detected", parameter=param, confidence=confidence, status=status, payload_pair=f"{pending[2]} and {index + 1}")
                    # Two matching, distinct representations are enough. Mark
                    # the unused remainder as deliberately skipped work.
                    skipped = len(LFI_PAYLOADS) - (index + 1)
                    if skipped:
                        self._planned_probes = max(self._completed_probes, self._planned_probes - skipped)
                        self._emit("probe_skip", "Remaining canaries skipped after corroboration", parameter=param, skipped=skipped)
                        if self._planned_probes:
                            self._set_progress(30 + 65 * self._completed_probes / self._planned_probes, "Canary corroboration complete")
                    return True
                self._emit("analysis", "Response compared against baseline", parameter=param, payload_index=index + 1, indicator=indicator, confidence=confidence)
                pending = (indicator, normalized, str(index + 1), detection)
            return False

        if self.mode == "lfi":
            targets: list[tuple[str, str, str | None]] = []
            if self.explicit_fuzz:
                if self.base in endpoints:
                    targets = [(self.base, str(spec[2]), str(spec[0])) for spec in self._explicit_marker_specs]
            else:
                for endpoint, names in endpoints.items():
                    # Reuse the same validated candidate policy used for
                    # coverage metrics and passive RFI discovery. In
                    # particular, never replace observed credential/session
                    # parameter values during automatic probing.
                    for name in self._candidate_names(names):
                        targets.append((endpoint, name, None))

            seen_targets: set[tuple[str, str, str | None]] = set()
            unique_targets = list(dict.fromkeys(targets))
            # The plan reflects work that can actually be attempted under the
            # remaining global request budget, not every theoretical candidate.
            available_requests = max(0, self.max_requests - self.requests)
            self._planned_probes = min(
                len(unique_targets) * len(LFI_PAYLOADS),
                available_requests,
            )
            self._emit(
                "stage",
                "Running bounded LFI/path-traversal canary checks",
                stage="testing",
                parameters=len(unique_targets),
                payloads_per_parameter=len(LFI_PAYLOADS),
                planned_probes=self._planned_probes,
                remaining_request_budget=available_requests,
            )
            for endpoint, param, marker_kind in unique_targets:
                key = (endpoint, param, marker_kind)
                if key in seen_targets:
                    continue
                seen_targets.add(key)
                if self.requests >= self.max_requests:
                    break
                report.parameters_tested += 1
                if param not in report.tested_parameter_names:
                    report.tested_parameter_names.append(param)
                confirmed = test_parameter(endpoint, param, marker_kind)
                if confirmed and not self.explicit_fuzz:
                    # Default automatic mode stops after a corroborated result.
                    # Drop all remaining parameters from the progress denominator.
                    skipped = max(0, self._planned_probes - self._completed_probes)
                    if skipped:
                        self._planned_probes = self._completed_probes
                        self._emit("probe_skip", "Remaining parameter checks skipped after a corroborated finding", skipped=skipped)
                    break
                if self.requests >= self.max_requests:
                    break

            if self.requests >= self.max_requests and report.parameters_tested < len(targets):
                report.notes.append("Stopped at the built-in 100-request safety budget; some candidate parameter checks may remain untested.")
            self._set_progress(95, "LFI/path-traversal assessment phase complete")
        else:
            self._set_progress(95, "Passive RFI candidate discovery complete")
            self._emit("stage", "Completing passive RFI candidate discovery", stage="rfi-discovery")
            report.notes.append("RFI mode is passive candidate discovery only; it does not inject external URLs or perform callback tests.")
            report.notes.append("Potential file/URL parameter names (observed and built-in candidates): " + ", ".join(self._candidate_names(observed)[:60]))

        if report.findings:
            report.notes.append("A canary match is strong evidence for manual validation, not a substitute for confirming impact in the application owner's test environment.")
        elif self.mode == "lfi":
            report.notes.append("No repeatable low-sensitivity canary was observed. This does not prove the target is free of LFI/path-traversal vulnerabilities.")
        if self.control is not None:
            self.control.checkpoint()
        report.requests_sent = self.requests
        report.finished_at = datetime.now(timezone.utc).isoformat()
        self.output.parent.mkdir(parents=True, exist_ok=True)
        suffix = self.output.suffix.lower()
        if suffix in {".html", ".htm"}:
            self.output.write_text(report.to_html(), encoding="utf-8")
        elif suffix == ".sarif":
            self.output.write_text(report.to_sarif() + "\n", encoding="utf-8")
        else:
            self.output.write_text(report.to_json() + "\n", encoding="utf-8")
        self._emit("complete", "Scan completed", report=str(self.output.resolve()), requests=report.requests_sent, pages=report.pages_discovered, parameters_tested=report.parameters_tested, findings=len(report.findings))
        self._set_progress(100, "Report saved; scan completed")
        return report
