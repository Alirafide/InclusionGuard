from __future__ import annotations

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

USER_AGENT = "InclusionGuard/2.2.1 (+authorized, non-destructive assessment)"
MAX_BODY = 750_000
LFI_PAYLOADS = (
    "../../../../../../../../etc/hostname",
    "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fhostname",
    "..%252f..%252f..%252f..%252fetc%252fhostname",
    "..\\..\\..\\..\\Windows\\win.ini",
)
LFI_MARKERS = ("localhost", "[fonts]", "for 16-bit app support")
PARAMETER_WORDS = (
    "file", "filename", "path", "page", "template", "include", "inc", "view",
    "document", "folder", "root", "download", "image", "img", "lang", "module",
    "dir", "layout", "content", "read", "load", "url", "src", "resource",
)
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
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "form":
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


@dataclass
class AutoReport:
    target: str
    mode: str
    started_at: str
    finished_at: str = ""
    pages_discovered: int = 0
    parameters_discovered: int = 0
    requests_sent: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_html(self):
        rows = []
        for f in self.findings:
            values = (f.type, f.severity, f.confidence, f.url, f.parameter, f.payload_label,
                      f.status_code, f.evidence, f.remediation)
            rows.append("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in values) + "</tr>")
        if not rows:
            rows.append('<tr><td colspan="9">No verified canary findings.</td></tr>')
        notes = "".join(f"<li>{html.escape(n)}</li>" for n in self.notes)
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>InclusionGuard Report</title><style>
body{{font:15px/1.55 system-ui,sans-serif;margin:2rem;background:#f4f6fa;color:#172033}}main{{max-width:1200px;margin:auto}}header,.card{{background:#fff;padding:1.3rem;border-radius:12px;margin:1rem 0;box-shadow:0 2px 12px #17203312}}.muted{{color:#667085}}.stats{{display:flex;gap:1rem;flex-wrap:wrap}}.stats div{{background:#eef3fb;padding:.8rem 1rem;border-radius:8px}}table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{padding:.7rem;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#edf2f8}}.tablewrap{{overflow:auto}}</style></head><body><main>
<header><h1>InclusionGuard</h1><div class="muted">Automated Web Security Assessment · {html.escape(self.started_at)}</div><p><b>Target:</b> {html.escape(self.target)}</p><p><b>Mode:</b> {html.escape(self.mode.upper())}</p></header>
<section class="card stats"><div><b>{self.pages_discovered}</b><br>Pages</div><div><b>{self.parameters_discovered}</b><br>Parameters</div><div><b>{self.requests_sent}</b><br>Requests</div><div><b>{len(self.findings)}</b><br>Findings</div></section>
<section class="card"><h2>Findings</h2><div class="tablewrap"><table><thead><tr><th>Type</th><th>Severity</th><th>Confidence</th><th>URL</th><th>Parameter</th><th>Probe</th><th>HTTP</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<section class="card"><h2>Scope & Notes</h2><ul>{notes}</ul><p class="muted">Generated by InclusionGuard 2.2.1. A negative result does not prove that the target is secure.</p></section></main></body></html>"""


class AutoScanner:
    def __init__(self, url: str, mode: str = "lfi", output: str | Path = "inclusionguard-report.json"):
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
        self._check_dns_scope(self.origin[1])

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
        if not self._in_scope(url):
            raise ScopeError(f"Blocked out-of-scope URL: {url}")
        self._check_dns_scope(self.origin[1])
        if self.requests >= self.max_requests:
            return None, "", b""
        self.requests += 1
        time.sleep(self.delay)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain,*/*;q=0.2"})
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
                return response.status, response.headers.get("Content-Type", ""), response.read(MAX_BODY)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(MAX_BODY)
            except OSError:
                body = b""
            return exc.code, exc.headers.get("Content-Type", ""), body
        except (urllib.error.URLError, TimeoutError, OSError):
            return None, "", b""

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
        p = urllib.parse.urlsplit(url)
        pairs = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True) if k != name]
        pairs.append((name, value))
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

    def _parameter_url(self, endpoint: str, name: str, value: str) -> str:
        if any(marker_name == name for _, marker_name in self._path_markers_for(endpoint)):
            return self._set_path_param(endpoint, name, value)
        return self._set_param(endpoint, name, value)

    def discover(self):
        queue, seen, endpoints = [self.base], set(), {}
        while queue and len(seen) < self.max_pages and self.requests < self.max_requests:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            status, ctype, body = self._request(current)
            if status is None:
                continue
            self._baseline[current] = body
            names = {k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(current).query, keep_blank_values=True)}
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
                        names.update(form_names)
                        if form_url not in seen and form_url not in queue:
                            queue.append(form_url)
            if status < 400:
                endpoints[current] = names
        return endpoints

    def scan(self):
        report = AutoReport(self.base, self.mode, datetime.now(timezone.utc).isoformat())
        report.notes.extend([
            "Authorization is required: run only against systems you own or have explicit permission to test.",
            "Explicit fuzz markers use /<parameter>=fuzz or ?<parameter>=fuzz; the parameter name is arbitrary and only marked parameters are tested.",
            "Same-origin GET requests only; forms are not submitted and redirects are not followed.",
            "LFI checks use low-sensitivity OS-identification canaries only.",
            "No password files, private keys, application secrets, cloud metadata, log poisoning, or code execution are attempted.",
        ])
        endpoints = self.discover()
        report.pages_discovered = len(endpoints)
        params = {k for names in endpoints.values() for k in names}
        params.update(PARAMETER_WORDS)
        params = {p for p in params if p and len(p) <= 64 and p.lower() not in {"submit", "csrf", "token", "password", "passwd", "auth", "session"}}
        report.parameters_discovered = len(params)
        if self.explicit_fuzz:
            marker_names = ", ".join(str(spec[2]) for spec in self._explicit_marker_specs)
            report.notes.append(f"Explicit fuzz marker detected for: {marker_names}. Only these marked parameter(s) are tested.")

        if self.mode == "lfi":
            def test_parameter(endpoint: str, param: str) -> bool:
                for index, payload in enumerate(LFI_PAYLOADS):
                    if self.requests >= self.max_requests:
                        return False
                    status, _, body = self._request(self._parameter_url(endpoint, param, payload))
                    if status is None:
                        continue
                    text = body.decode("utf-8", "replace").lower()
                    baseline = self._baseline.get(endpoint, b"").decode("utf-8", "replace").lower()
                    marker = next((m for m in LFI_MARKERS if m in text and m not in baseline), None)
                    if marker is None and body != self._baseline.get(endpoint, b"") and status < 400:
                        candidate = text.strip()
                        if len(candidate) <= 255 and "\n" not in candidate and "<" not in candidate and ">" not in candidate and all(ch.isalnum() or ch in ".-_" for ch in candidate):
                            marker = "hostname-like canary content"
                    if marker:
                        report.findings.append(Finding(
                            "LFI / Path Traversal", "High", "High",
                            self._parameter_url(endpoint, param, "[REDACTED_CANARY]"), param,
                            f"low-sensitivity canary variant {index + 1}", status,
                            f"Response contained a low-sensitivity OS canary indicator ({marker!r}); response body was not stored.",
                            "Avoid passing user-controlled paths to file APIs. Canonicalize paths, enforce an allowlisted base directory, reject traversal after decoding, and run with least privilege.",
                        ))
                        return True
                return False

            # An explicit fuzz marker is a precise instruction: test only that parameter.
            if self.explicit_fuzz:
                selected_names = {str(spec[2]) for spec in self._explicit_marker_specs}
                targets = [(self.base, selected_names)] if self.base in endpoints else []
            else:
                targets = list(endpoints.items())

            # Prioritize observed parameters; explicit mode never fans out to unrelated names.
            for endpoint, discovered in targets:
                selected = sorted(discovered.intersection(selected_names)) if self.explicit_fuzz else sorted(discovered)
                for param in selected:
                    if test_parameter(endpoint, param):
                        break
                    if self.requests >= self.max_requests:
                        break
                if self.requests >= self.max_requests or report.findings:
                    break
            if not self.explicit_fuzz and not report.findings and self.requests < self.max_requests:
                for endpoint, discovered in endpoints.items():
                    for param in PARAMETER_WORDS[:3]:
                        if param in discovered:
                            continue
                        if test_parameter(endpoint, param):
                            break
                        if self.requests >= self.max_requests:
                            break
                    if self.requests >= self.max_requests or report.findings:
                        break
        else:
            report.notes.append("RFI mode is passive candidate discovery only; no external URL is injected or fetched automatically.")
            report.notes.append("Potential file/URL parameters: " + (", ".join(sorted(params)[:40]) or "none"))

        if self.requests >= self.max_requests:
            report.notes.append("Stopped at the built-in 100-request safety budget.")
        if not report.findings and self.mode == "lfi":
            report.notes.append("No low-sensitivity canary was observed. This does not prove the target is free of LFI/path-traversal vulnerabilities.")
        report.requests_sent = self.requests
        report.finished_at = datetime.now(timezone.utc).isoformat()
        self.output.parent.mkdir(parents=True, exist_ok=True)
        if self.output.suffix.lower() in {".html", ".htm"}:
            self.output.write_text(report.to_html(), encoding="utf-8")
        else:
            self.output.write_text(report.to_json() + "\n", encoding="utf-8")
        return report
