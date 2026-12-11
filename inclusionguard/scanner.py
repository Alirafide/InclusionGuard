from __future__ import annotations

import ipaddress
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from pathlib import PurePosixPath, PureWindowsPath
from typing import Iterable


USER_AGENT = "InclusionGuard/1.0 (+authorized security testing; contact site owner)"


class ScopeError(ValueError):
    """Raised when a URL falls outside the explicitly authorized scope."""


@dataclass
class Finding:
    kind: str
    url: str
    parameter: str
    status: int | None
    evidence: str
    confidence: str = "high"


@dataclass
class ScanSummary:
    target: str
    mode: str
    requests_sent: int = 0
    pages_seen: int = 0
    candidates_tested: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        payload = asdict(self)
        return json.dumps(payload, indent=2, ensure_ascii=False)


class PageParser(HTMLParser):
    """Extract same-page navigation and safe GET form field names only."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.get_forms: list[tuple[str, list[str]]] = []
        self._form_action: str | None = None
        self._form_method: str = "get"
        self._form_names: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"] or "")
        elif tag == "form":
            self._form_action = a.get("action") or ""
            self._form_method = (a.get("method") or "get").lower()
            self._form_names = []
        elif tag in {"input", "select", "textarea", "button"} and self._form_action is not None:
            name = a.get("name")
            if name:
                self._form_names.append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form_action is not None:
            if self._form_method == "get":
                self.get_forms.append((self._form_action, list(self._form_names)))
            self._form_action = None
            self._form_method = "get"
            self._form_names = []


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow redirects; avoids leaving the authorized origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class InclusionScanner:
    def __init__(
        self,
        *,
        base_url: str,
        allowed_hosts: Iterable[str],
        mode: str,
        parameters: list[str],
        lfi_canary_path: str | None = None,
        lfi_marker: str | None = None,
        rfi_canary_url: str | None = None,
        rfi_marker: str | None = None,
        canary_hosts: Iterable[str] = (),
        discover_paths: bool = False,
        paths: list[str] | None = None,
        max_pages: int = 15,
        max_requests: int = 120,
        delay: float = 0.4,
        timeout: float = 8.0,
    ) -> None:
        self.base = self._parse_http_url(base_url)
        self.origin = self._origin(self.base)
        self.allowed_hosts = {h.strip().lower().rstrip(".") for h in allowed_hosts if h.strip()}
        self.canary_hosts = {h.strip().lower().rstrip(".") for h in canary_hosts if h.strip()}
        if self.base.hostname.lower().rstrip(".") not in self.allowed_hosts:
            raise ScopeError("The base URL host must be included in --allow-host.")
        self.mode = mode
        if mode not in {"lfi", "rfi", "both"}:
            raise ValueError("mode must be lfi, rfi, or both")
        self.parameters = list(dict.fromkeys(p.strip() for p in parameters if p.strip()))[:100]
        self.lfi_canary_path = lfi_canary_path
        self.lfi_marker = lfi_marker
        self.rfi_canary_url = rfi_canary_url
        self.rfi_marker = rfi_marker
        self.discover_paths = discover_paths
        self.paths = paths or []
        self.max_pages = max(1, min(max_pages, 100))
        self.max_requests = max(1, min(max_requests, 500))
        self.delay = max(0.0, min(delay, 10.0))
        self.timeout = max(1.0, min(timeout, 30.0))
        self.requests_sent = 0
        self._opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
        )
        self._validate_canaries()

    @staticmethod
    def _parse_http_url(url: str) -> urllib.parse.ParseResult:
        p = urllib.parse.urlparse(url)
        if p.scheme not in {"http", "https"} or not p.hostname:
            raise ValueError("URL must be an absolute http:// or https:// URL")
        if p.username or p.password:
            raise ValueError("Credentials in URLs are not allowed")
        if p.fragment:
            p = p._replace(fragment="")
        return p

    @staticmethod
    def _origin(p: urllib.parse.ParseResult) -> tuple[str, str, int | None]:
        return (p.scheme.lower(), (p.hostname or "").lower().rstrip("."), p.port)

    @staticmethod
    def _validate_local_canary_path(path: str) -> None:
        if not path or "\x00" in path:
            raise ValueError("LFI canary path is missing or invalid")
        if ".." in path.replace("\\", "/").split("/"):
            raise ValueError("LFI canary path must not contain parent traversal")
        if not (PurePosixPath(path).is_absolute() or PureWindowsPath(path).is_absolute()):
            raise ValueError("LFI canary path must be an absolute path on the web server")

    def _validate_canaries(self) -> None:
        if self.mode in {"lfi", "both"}:
            if not self.lfi_canary_path or not self.lfi_marker:
                raise ValueError("LFI mode requires --lfi-canary-path and --lfi-marker")
            self._validate_local_canary_path(self.lfi_canary_path)
            if len(self.lfi_marker) < 8:
                raise ValueError("LFI marker must be at least 8 characters")
        if self.mode in {"rfi", "both"}:
            if not self.rfi_canary_url or not self.rfi_marker:
                raise ValueError("RFI mode requires --rfi-canary-url and --rfi-marker")
            canary = self._parse_http_url(self.rfi_canary_url)
            if canary.scheme != "https":
                raise ValueError("RFI canary must use HTTPS")
            canary_host = canary.hostname.lower().rstrip(".")
            if canary_host not in self.canary_hosts:
                raise ScopeError("RFI canary host must be explicitly listed with --allow-canary-host")
            if canary_host == "localhost" or canary_host.endswith((".localhost", ".local", ".internal")):
                raise ScopeError("RFI canary must use a public host, not a local or internal hostname")
            try:
                canary_ip = ipaddress.ip_address(canary_host)
            except ValueError:
                canary_ip = None
            if canary_ip is not None and not canary_ip.is_global:
                raise ScopeError("RFI canary IP must be publicly routable")
            if canary_ip is None and canary_host.replace(".", "").isdigit():
                raise ScopeError("Numeric-only RFI canary hostnames are not allowed")
            if len(self.rfi_marker) < 8:
                raise ValueError("RFI marker must be at least 8 characters")

    def _assert_in_scope(self, url: str) -> urllib.parse.ParseResult:
        parsed = self._parse_http_url(url)
        if self._origin(parsed) != self.origin:
            raise ScopeError(f"Refusing out-of-origin URL: {url}")
        if (parsed.hostname or "").lower().rstrip(".") not in self.allowed_hosts:
            raise ScopeError(f"Refusing host outside allowlist: {url}")
        return parsed

    def _request(self, url: str) -> tuple[int | None, str, bytes]:
        self._assert_in_scope(url)
        if self.requests_sent >= self.max_requests:
            return None, "", b""
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"})
        self.requests_sent += 1
        if self.delay:
            time.sleep(self.delay)
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
                return response.status, response.headers.get("Content-Type", ""), response.read(1_500_000)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(1_500_000)
            except Exception:
                body = b""
            return exc.code, exc.headers.get("Content-Type", "") if exc.headers else "", body
        except (urllib.error.URLError, TimeoutError, OSError):
            return None, "", b""

    @staticmethod
    def _with_parameter(url: str, name: str, value: str) -> str:
        p = urllib.parse.urlsplit(url)
        pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
        pairs = [(k, v) for k, v in pairs if k != name]
        pairs.append((name, value))
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", urllib.parse.urlencode(pairs), ""))

    def _absolute_same_origin(self, candidate: str, current: str) -> str | None:
        joined = urllib.parse.urljoin(current, candidate)
        try:
            self._assert_in_scope(joined)
            p = urllib.parse.urlsplit(joined)
            return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))
        except (ValueError, ScopeError):
            return None

    def _discover(self, summary: ScanSummary) -> tuple[list[str], dict[str, set[str]]]:
        queue = [urllib.parse.urlunparse(self.base)]
        seen: set[str] = set()
        endpoints: list[str] = []
        endpoint_params: dict[str, set[str]] = {}
        while queue and len(seen) < self.max_pages and self.requests_sent < self.max_requests:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            status, content_type, body = self._request(url)
            if status is None:
                continue
            if 200 <= status < 400:
                endpoints.append(url)
            endpoint_params.setdefault(url, set()).update(k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
            if "html" not in content_type.lower() and not body.lstrip().lower().startswith((b"<!doctype html", b"<html")):
                continue
            parser = PageParser()
            try:
                parser.feed(body.decode("utf-8", errors="replace"))
            except Exception:
                continue
            for href in parser.links:
                link = self._absolute_same_origin(href, url)
                if link and link not in seen and link not in queue and len(queue) + len(seen) < self.max_pages * 3:
                    queue.append(link)
            for action, names in parser.get_forms:
                form_url = self._absolute_same_origin(action, url)
                if form_url:
                    endpoint_params.setdefault(form_url, set()).update(names)
                    if form_url not in seen and form_url not in queue:
                        queue.append(form_url)
        if self.discover_paths:
            for path in self.paths:
                if self.requests_sent >= self.max_requests:
                    break
                candidate = self._absolute_same_origin(path, self.base.geturl())
                if not candidate or candidate in seen:
                    continue
                status, _, _ = self._request(candidate)
                if status is not None and 200 <= status < 400:
                    endpoints.append(candidate)
                    endpoint_params.setdefault(candidate, set()).update(
                        k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(candidate).query)
                    )
        summary.pages_seen = len(seen)
        return list(dict.fromkeys(endpoints)), endpoint_params

    def scan(self) -> ScanSummary:
        summary = ScanSummary(target=self.base.geturl(), mode=self.mode)
        endpoints, endpoint_params = self._discover(summary)
        summary.notes.append("Only same-origin GET requests were sent; redirects were not followed.")
        summary.notes.append("No sensitive system files, traversal bypasses, POST forms, or internal-network URLs were tested.")
        if not endpoints:
            summary.notes.append("No reachable same-origin pages were discovered within the request budget.")
        modes = []
        if self.mode in {"lfi", "both"}:
            modes.append(("LFI", self.lfi_canary_path or "", self.lfi_marker or ""))
        if self.mode in {"rfi", "both"}:
            modes.append(("RFI", self.rfi_canary_url or "", self.rfi_marker or ""))
        for endpoint in endpoints:
            names = list(dict.fromkeys(list(endpoint_params.get(endpoint, set())) + self.parameters))
            for name in names:
                if self.requests_sent >= self.max_requests:
                    summary.notes.append("Stopped at the configured maximum request budget.")
                    break
                if not name or len(name) > 80:
                    continue
                for kind, canary_value, marker in modes:
                    if self.requests_sent >= self.max_requests:
                        break
                    test_url = self._with_parameter(endpoint, name, canary_value)
                    status, _, body = self._request(test_url)
                    summary.candidates_tested += 1
                    if marker.encode("utf-8") in body:
                        summary.findings.append(Finding(
                            kind=kind,
                            url=self._with_parameter(endpoint, name, "[CANARY_REDACTED]"),
                            parameter=name,
                            status=status,
                            evidence=f"Configured {kind} canary marker was present in the response.",
                        ))
            if self.requests_sent >= self.max_requests:
                break
        summary.requests_sent = self.requests_sent
        if not summary.findings:
            summary.notes.append("No canary marker was observed. This is not proof that the site is free of inclusion flaws.")
        return summary
