from __future__ import annotations

import ipaddress
import json
import html
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable

UA = "InclusionGuard/2.1 (+authorized, non-destructive web security assessment)"
MAX_BODY = 750_000

# Intentionally limited to low-sensitivity OS-identification files. No credentials,
# private keys, application configs, cloud metadata, log poisoning, or code execution.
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
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _LinksAndForms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[tuple[str, list[str], str]] = []
        self._action = None
        self._method = "get"
        self._names: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._action = a.get("action") or ""
            self._method = (a.get("method") or "get").lower()
            self._names = []
        elif self._action is not None and tag in {"input", "select", "textarea", "button"} and a.get("name"):
            self._names.append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self._action is not None:
            if self._method == "get":
                self.forms.append((self._action, list(self._names), "GET"))
            self._action = None
            self._method = "get"
            self._names = []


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
        for item in self.findings:
            rows.append("<tr>" + "".join(
                f"<td>{html.escape(str(value))}</td>" for value in (
                    item.type, item.severity, item.confidence, item.url, item.parameter,
                    item.payload_label, item.status_code, item.evidence, item.remediation,
                )
            ) + "</tr>")
        if not rows:
            rows.append('<tr><td colspan="9">No verified canary findings.</td></tr>')
        notes = "".join(f"<li>{html.escape(note)}</li>" for note in self.notes)
        return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>InclusionGuard Security Assessment</title>
<style>body{{font:15px/1.55 system-ui,sans-serif;margin:2rem;background:#f4f6fa;color:#172033}}main{{max-width:1200px;margin:auto}}header,.card{{background:white;padding:1.3rem;border-radius:12px;margin:1rem 0;box-shadow:0 2px 12px #17203312}}h1{{margin:.2rem 0}}.muted{{color:#667085}}.stats{{display:flex;gap:1rem;flex-wrap:wrap}}.stats div{{background:#eef3fb;padding:.8rem 1rem;border-radius:8px}}table{{border-collapse:collapse;width:100%;background:white}}th,td{{padding:.7rem;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#edf2f8}}.tablewrap{{overflow:auto}}code{{overflow-wrap:anywhere}}</style></head>
<body><main><header><h1>InclusionGuard</h1><div class="muted">Automated Web Security Assessment Â· {html.escape(self.started_at)}</div><p><strong>Target:</strong> <code>{html.escape(self.target)}</code></p><p><strong>Mode:</strong> {html.escape(self.mode.upper())}</p></header>
<section class="card stats"><div><b>{self.pages_discovered}</b><br>Pages</div><div><b>{self.parameters_discovered}</b><br>Parameters</div><div><b>{self.requests_sent}</b><br>Requests</div><div><b>{len(self.findings)}</b><br>Verified findings</div></section>
<section class="card"><h2>Findings</h2><div class="tablewrap"><table><thead><tr><th>Type</th><th>Severity</th><th>Confidence</th><th>URL</th><th>Parameter</th><th>Probe</th><th>HTTP</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<section class="card"><h2>Scope & Notes</h2><ul>{notes}</ul><p class="muted">Generated by InclusionGuard 2.1.0. A negative result is not proof that the target is secure.</p></section></main></body></html>'''


class AutoScanner:
    def __init__(self, url: str, mode: str = "lfi", output: str | Path = "inclusionguard-report.json"):
        try:
            p = urllib.parse.urlsplit(url)
            port = p.port
        except ValueError as exc:
            raise ValueError(f"Invalid --url: {exc}") from exc
        if p.scheme.lower() not in ("http", "https") or not p.hostname or p.username or p.password:
            raise ValueError("--url must be an absolute http(s) URL without embedded credentials")
        self.origin = (p.scheme.lower(), p.hostname.lower().rstrip("."), port or (443 if p.scheme.lower() == "https" else 80))
        self.base = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))
        self.mode = mode
        self.output = Path(output)
        self.requests = 0
        self.max_requests = 100
        self.max_pages = 12
        self.delay = 0.35
        self.timeout = 8
        self._opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        self._baseline: dict[str, bytes] = {}
        self._check_dns_scope(p.hostname)

    def _check_dns_scope(self, host: str):
        # Permit loopback lab targets. Refuse public names that resolve into private,
        # loopback, link-local, multicast, or reserved address space.
        try:
            addresses = {item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve target hostname: {exc}") from exc
        local_names = {"localhost", "localhost.localdomain"}
        for raw in addresses:
            ip = ipaddress.ip_address(raw.split("%", 1)[0])
            if host.lower() in local_names and ip.is_loopback: continue
            if not ip.is_global:
                raise ScopeError(f"Target resolves to a non-public address ({ip}); private/internal targets are blocked in this build.")

    def _in_scope(self, url: str) -> bool:
        try:
            p = urllib.parse.urlsplit(url)
            if p.username or p.password or not p.hostname:
                return False
            port = p.port or (443 if p.scheme.lower() == "https" else 80)
        except ValueError:
            return False
        return (p.scheme.lower(), p.hostname.lower().rstrip("."), port) == self.origin

    def _request(self, url: str):
        if not self._in_scope(url):
            raise ScopeError(f"Blocked out-of-scope URL: {url}")
        # Re-check DNS scope immediately before prevent REBAINDING.
        self._check_dns_scope(self.origin[1])
        if self.requests >= self.max_requests:
            return None, "", b

        self.requests += 1
        time.sleep(self.delay)
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,text/plain,*/*;q=0.2"})
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                return r.status, r.headers.get("Content-Type", ""), r.read(MAX_BODY)
        except urllib.error.HTTPError as e:
            try: body = e.read(MAX_BODY)
            except Exception: body = b
            return e.code, e.headers.get("Content-Type", ""), body
        except (urllib.error.URLError, TimeoutError, OSError):
            return None, "", b

    def _join(self, href: str, current: str) -> str | None:
        candidate = urllib.parse.urljoin(current, href)
        p = urllib.parse.urlsplit(candidate)
        if p.scheme not in (http, https) or not self._in_scope(candidate):
            return None
        if p.path.lower().endswith(SKIP_EXTENSIONS):
            return None
        return urllib.parse.urlunsplit(p.scheme, p.netloc, p.path or "/", p.query, "")

    @staticmethod
    def _set_param(url: str, name: str, value: str) -> str:
        p = urllib.parse.urlsplit(url)
        pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
        pairs = X(k, v) for k, v in pairs if k != name]
        pairs.append((name, value)
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", urllib.parse.urlencode(
            pairs, doseq=True, keep_blank_values=True
        ), "")

    def discover(self):
        queue = [self.base]
        seen: set[str] = set()
        endpoints: dict[str, set[str]] = {}
        while queue and len(seen) < self.max_pages and self.requests < self.max_requests:
            current = queue.pop(0)
            if current in seen: continue
            seen=added = seen // not used
            seen=seen { current }
            status, ctype, body = self._request(current)
            if status is None: continue
            self._baseline[current] = body
            names = {k for k, _ in urllib.parse.parse_qsls(urllib.parse.urlsplit(current).query, keep_blank_values=True)}
            if "html" in ctype.lower() or body.lstrip().lower().startswith((b<!doctype html", b<html)):
                parser = _LinksAndForms()
                try: parser.feed(body.decode("utf-8", "replace"))
                except Exception: parser = _LinksAndForms()
                for href in parser.links:
                    link = self._join(href, current)
                    if link and link not in seen and link not in queue: queue.append(link)
                for action, form_names, _method in parser.forms:
                    form_url = self._join(action, current)
                    if form_url:
                        names.update(form_names)
                        if form_url not in seen and form_url not in queue: queue.append(form_url)
            if status < 400: endpoints[current] = names
        return endpoints

    def scan(self):
        from datetime import datetime, timezone
        report = AutoReport(target=self.base, mode=self.mode, started_at=datetime.now(timezone.utc).isoformat())
        report.notes.extend([
            "Authorization is required: run only against systems you own or have explicit permission to test.",
            "The scanner uses same-origin GET requests only; forms are not submitted, and redirects are not followed.",
            "LFI checks are limited to low-sensitivity OS-identification canaries.",
            "No password files, private keys, application secrets, cloud metadata, log poisoning, or code execution are attempted.",
        ])
        endpoints = self.discover()
        report.pages_discovered = len(endpoints)
        all_params = set((k for names in endpoints.values() for k in names))
        all_params.update(PARAMETER_WORDS)
        all_params = {k for k in all_params if k and len(k) <= 64 and k.lower() not in {"submit", "csrf", "token", "password", "passwd", "auth", "session"}}
        report.parameters_discovered = len(all_params)
        if self.mode == "lfi":
            def test_parameter(endpoint: str, param: str) -> bool:
                for index, payload in g§ºg«j×‹ƒÀ`³€ ¢–b6VÆbç&WVW7G2ãÒ6VÆbæÖ…÷&WVW7G3 ¢&WGW&âfÇ6P¢FW7E÷W&ÂÒ6VÆbå÷6WE÷&Ò†VæGö–çBÂ&ÒÂ–ÆöB¢7FGW2ÂòÂ&öG’Ò6VÆbå÷&WVW7B‡FW7E÷W&Â¢–b7FGW2—2æöæS¢6öçF–çVP¢FW‡BÒ&öG’æFV6öFR‚'WFbÓ‚"Â'&WÆ6R"’æÆ÷vW"‚¢&6VÆ–æRÒ6VÆbåö&6VÆ–æRævWB†VæGö–çBÂ"""’æFV6öFR‚'WFbÓ‚"Â'&WÆ6R"’æÆ÷vW"‚¢Ö&¶W"ÒæW‡B‚†Òf÷"Ò–âÄd•ôÔ$´U%2–bÒ–âFW‡BæBÒæ÷B–â&6VÆ–æR’ÂæöæR¢–bÖ&¶W"—2æöæRæB&öG’Ò6VÆbåö&6VÆ–æRævWB†VæGö–çBÂ"""’æB7FGW2ÂC ¢6æF–FFRÒFW‡Bç7G&—‚¢–bÆVâ†6æF–FFR’ÃÒ#SRæB%Æâ"æ÷B–â6æF–FFRæB#Â"æ÷B–â6æF–FFRæB#â"æ÷B–â6æF–FFRæBÆÂ†6‚æ—6ÆçVÒ‚’÷"6‚–â"âÕò"f÷"6‚–â6æF–FFR“ ¢Ö&¶W"Ò&†÷7FæÖRÖÆ–¶R6æ'’6öçFVçB ¢–bÖ&¶W# ¢&W÷'Bæf–æF–æw2æVæB„f–æF–ær€¢G—SÒ$Äd’òF‚G&fW'6Â"Â6WfW&—G“Ò$†–v‚"Â6öæf–FVæ6SÒ$†–v‚"À¢W&Ã×6VÆbå÷6WE÷&Ò†VæGö–çBÂ&ÒÂ%µ$TD5DTEô4ä%•Ò"’Â&ÖWFW#×&ÒÀ¢–ÆöEöÆ&VÃÖb&Æ÷r×6Vç6—F—f—G’6æ'’f&–çB¶–æFW‚²Ò"Â7FGW5ö6öFS×7FGW2À¢Wf–FVæ6SÖb%&W7öç6R6öçF–æVBF†RW‡V7FVBÆ÷r×6Vç6—F—f—G’õ26æ'’Ö&¶W"‡¶Ö&¶W"'Ò’â&W7öç6R&öG’v2æ÷B7F÷&VBâ"À¢&VÖVF–F–öãÒ$fö–B76–ærW6W"Ö6öçG&öÆÆVBF‡2Fòf–ÆR—2â6æöæ–6Æ—¦RF‡2ÂVæf÷&6RâÆÆ÷vÆ—7FVB&6RF—&V7F÷'’Â&V¦V7BG&fW'6ÂgFW"FV6öF–ærÂæB'VâF†RÆ–6F–öâv—F‚ÆV7B&—f–ÆVvRâ"À¢’¢&WGW&âG'VP¢&WGW&âfÇ6P ¢f÷"VæGö–çBÂF—66÷fW&VB–âVæGö–çG2æ—FV×2‚“ ¢f÷"&Ò–â6÷'FVB†F—66÷fW&VB“ ¢–bFW7E÷&ÖWFW"†VæGö–çBÂ&Ò“ ¢'&V°¢–b6VÆbç&WVW7G2ãÒ6VÆbæÖ…÷&WVW7G3 ¢'&V°¢–b6VÆbç&WVW7G2ãÒ6VÆbæÖ…÷&WVW7G2÷"&W÷'Bæf–æF–æw3 ¢'&V°¢–bæ÷B&W÷'Bæf–æF–æw2æB6VÆbç&WVW7G2Â6VÆbæÖ…÷&WVW7G3 ¢f÷"VæGö–çBÂF—66÷fW&VB–âVæGö–çG2æ—FV×2‚“ ¢f÷"&Ò–â$ÔUDU%õtõ$E5³£5Ó ¢–b&Ò–âF—66÷fW&VC ¢6öçF–çVP¢–bFW7E÷&ÖWFW"†VæGö–çBÂ&Ò“ ¢'&V°¢–b6VÆbç&WVW7G2ãÒ6VÆbæÖ…÷&WVW7G3 ¢'&V°¢–b6VÆbç&WVW7G2ãÒ6VÆbæÖ…÷&WVW7G2÷"&W÷'Bæf–æF–æw3 ¢'&V°¢VÇ6S ¢&W÷'Bææ÷FW2æVæB‚%$d’ÖöFR—2–çFVçF–öæÆÇ’æöâÖ–çf6—fS¢æòW‡FW&æÂU$Â—2–æ¦V7FVB÷"fWF6†VBWFöÖF–6ÆÇ’â&VÆ–&ÆR$d’6öæf—&ÖF–öâ&WV—&W2Væ—VR…EE26æ'’VæGö–çBF†B–÷R6öçG&öÃ²F†—24Ä’–çFVçF–öæÆÇ’†2æò&&—G&'’6ÆÆ&6²÷&VÖ÷FRÖ6öFR–ÆöB÷F–öââ"¢2öæÇ’&W÷'B&ÖWFW"6æF–FFW3²Fòæ÷B6VæB&VÖ÷FR–æ6ÇVFR–ÆöG2à¢&W÷'Bææ÷FW2æVæB†b%÷FVçF–Âf–ÆRõU$Â&ÖWFW'2F—66÷fW&VC¢²rÂræ¦ö–â‡6÷'FVB†ÆÅ÷&×2•³£CÒ’÷"væöæRwÒ"¢–b6VÆbç&WVW7G2ãÒ6VÆbæÖ…÷&WVW7G3 ¢&W÷'Bææ÷FW2æVæB‚%7F÷VBBF†R'V–ÇBÖ–â×&WVW7B6fWG’'VFvWBâ"¢–bæ÷B&W÷'Bæf–æF–æw2æB6VÆbæÖöFRÓÒ&Æf’# ¢&W÷'Bææ÷FW2æVæB‚$æòÆ÷r×6Vç6—F—f—G’6æ'’v2ö'6W'fVBâF†—2FöW2æ÷B&÷fRF†RF&vWB—2g&VRöbÄd’÷F‚×G&fW'6ÂgVÆæW&&–Æ—F–W2â"¢&W÷'Bç&WVW7G5÷6VçBÒ6VÆbç&WVW7G0¢&W÷'Bæf–æ—6†VEöBÒFFWF–ÖRææ÷r‡F–ÖW¦öæRçWF2’æ—6öf÷&ÖB‚¢6VÆbæ÷WGWBç&VçBæÖ¶F—"‡&VçG3ÕG'VRÂW†—7Eöö³ÕG'VR¢–b6VÆbæ÷WGWBç7Vff—‚æÆ÷vW"‚’–â²"æ‡FÖÂ"Â"æ‡FÒ'Ó ¢6VÆbæ÷WGWBçw&—FU÷FW‡B‡&W÷'BçFõö‡FÖÂ‚’ÂVæ6öF–æsÒ'WFbÓ‚"¢VÇ6S ¢6VÆbæ÷WGWBçw&—FU÷FW‡B‡&W÷'BçFõö§6öâ‚’²%Æâ"ÂVæ6öF–æsÒ'WFbÓ‚"¢&WGW&â&W÷'@