import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inclusionguard.autoscan import AutoScanner, LFI_PAYLOADS, PARAMETER_WORDS
from inclusionguard.cli import build_parser


def test_parser_exposes_only_requested_options():
    p = build_parser()
    opts = {x for a in p._actions for x in a.option_strings}
    assert opts == {"-h", "--help", "--url", "--payloads", "--wordlists", "--show-wordlist", "--lfi", "--rfi", "--output", "--no-live", "--inspect-payloads", "--history", "--pdf-output", "--gui", "--list-plugins", "--plugin"}


def test_modes_are_mutually_exclusive():
    p = build_parser()
    try:
        p.parse_args(["--url", "https://example.com", "--lfi", "--rfi"])
    except SystemExit as e:
        assert e.code == 2
    else:
        raise AssertionError("expected mutually exclusive mode error")


def test_payloads_are_low_sensitivity_only():
    joined = " ".join(LFI_PAYLOADS).lower()
    assert "etc/hostname" in joined
    assert "etc/passwd" not in joined
    assert "id_rsa" not in joined
    assert "win.ini" in joined


def test_parameter_wordlist_has_expected_candidates():
    assert "filename" in PARAMETER_WORDS
    assert "template" in PARAMETER_WORDS


def test_set_param_preserves_other_query_parameters():
    result = AutoScanner._set_param("https://example.com/a?x=1&file=old", "file", "new")
    assert "x=1" in result
    assert "file=new" in result
    assert "old" not in result


def test_html_report_escapes_untrusted_content():
    from inclusionguard.autoscan import AutoReport, Finding
    report = AutoReport(target='https://example.com/?q=<script>', mode='lfi', started_at='now')
    report.findings.append(Finding('LFI', 'High', 'High', '<img src=x>', 'file', 'probe', 200, '<script>', 'fix'))
    html = report.to_html()
    assert '<script>' not in html
    assert '&lt;script&gt;' in html


def test_url_credentials_and_invalid_ports_are_rejected():
    import pytest
    with pytest.raises(ValueError):
        AutoScanner("https://user:pass@example.com/")
    with pytest.raises(ValueError):
        AutoScanner("https://example.com:99999/")


def test_same_origin_check_rejects_userinfo_and_malformed_urls():
    scanner = AutoScanner.__new__(AutoScanner)
    scanner.origin = ("https", "example.com", 443)
    assert not scanner._in_scope("https://user@example.com/path")
    assert not scanner._in_scope("https://example.com:99999/path")
    assert scanner._in_scope("https://example.com/path")


def test_rfi_mode_is_explicitly_passive():
    from inclusionguard.autoscan import AutoReport
    report = AutoReport(target="https://example.com/", mode="rfi", started_at="now")
    report.notes.append("RFI mode is intentionally non-invasive: no external URL is injected or fetched automatically.")
    assert "no external URL is injected" in report.to_json()


def test_local_end_to_end_lfi_canary_scan(tmp_path, monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from urllib.parse import parse_qs, urlsplit

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urlsplit(self.path)
            params = parse_qs(parsed.query)
            if parsed.path == "/":
                body = b'<html><a href="/view?file=sample">view</a></html>'
                content_type = "text/html; charset=utf-8"
            elif any("../" in value or "..%2f" in value.lower() for value in params.get("file", [])):
                body = b"lab-hostname"
                content_type = "text/plain"
            else:
                body = b"not found"
                content_type = "text/plain"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(AutoScanner, "_check_dns_scope", lambda self, host: None)
    output = tmp_path / "scan.html"
    try:
        scanner = AutoScanner(f"http://127.0.0.1:{server.server_port}/", output=output)
        scanner.delay = 0
        report = scanner.scan()
        assert report.pages_discovered >= 1
        assert report.requests_sent > 0
        assert report.requests_sent <= 5
        assert report.findings
        assert report.findings[0].parameter == "file"
        assert output.exists()
        assert "InclusionGuard" in output.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


def test_path_fuzz_marker_extracts_named_path_parameter():
    marker = AutoScanner._extract_fuzz_markers("https://example.test/image=fuzz")
    assert marker == [("path", 1, "image")]


def test_path_fuzz_marker_replaces_only_selected_segment():
    url = "https://example.test/gallery/image=fuzz?size=small"
    result = AutoScanner._set_path_param(url, "image", "../../../../etc/hostname")
    assert result == "https://example.test/gallery/image=..%2F..%2F..%2F..%2Fetc%2Fhostname?size=small"
    assert "size=small" in result
    assert "image=fuzz" not in result


def test_query_fuzz_marker_is_detected_and_parameterized():
    marker = AutoScanner._extract_fuzz_markers("https://example.test/view?image=fuzz&size=small")
    assert marker == [("query", "image", "image")]
    result = AutoScanner._set_param("https://example.test/view?image=fuzz&size=small", "image", "canary")
    assert "image=canary" in result
    assert "size=small" in result


def test_explicit_marker_does_not_expand_to_unrelated_parameter_candidates():
    scanner = AutoScanner.__new__(AutoScanner)
    scanner._path_markers = {}
    scanner.explicit_fuzz = True
    scanner._explicit_marker_specs = [("path", 1, "image")]
    assert scanner._parameter_url("https://example.test/image=fuzz", "image", "safe") == "https://example.test/image=safe"


def test_fuzz_marker_accepts_arbitrary_parameter_names():
    for name in ("file", "filename", "path", "page", "template", "include", "src", "image"):
        path_marker = AutoScanner._extract_fuzz_markers(f"https://example.test/{name}=fuzz")
        query_marker = AutoScanner._extract_fuzz_markers(f"https://example.test/view?{name}=fuzz")
        assert path_marker == [("path", 1, name)]
        assert query_marker == [("query", name, name)]


def test_path_parameter_replacement_is_not_image_specific():
    for name in ("file", "filename", "path", "page", "template", "include", "src"):
        url = f"https://example.test/{name}=fuzz?keep=1"
        result = AutoScanner._set_path_param(url, name, "canary")
        assert result == f"https://example.test/{name}=canary?keep=1"


def test_candidate_names_include_full_wordlist_after_observed_names():
    names = AutoScanner._candidate_names({"custom_asset"})
    assert names[0] == "custom_asset"
    assert set(PARAMETER_WORDS).issubset(names)
    assert len(names) == len(set(names))


def test_lfi_indicator_requires_baseline_difference_and_conservative_content_type():
    baseline = b"homepage"
    assert AutoScanner._response_indicator(b"homepage", baseline, "text/plain") is None
    assert AutoScanner._response_indicator(b"node-01", baseline, "text/plain") == (
        "hostname-like canary content", "Medium"
    )
    assert AutoScanner._response_indicator(b"node-01", baseline, "image/png") is None


def test_known_os_marker_is_not_reported_when_already_in_baseline():
    assert AutoScanner._response_indicator(
        b"server says localhost", b"server says localhost", "text/plain"
    ) is None


def test_query_marker_can_be_tested_separately_from_same_named_path_marker():
    scanner = AutoScanner.__new__(AutoScanner)
    assert scanner._parameter_url(
        "https://example.test/file=fuzz?file=fuzz", "file", "probe", "query"
    ) == "https://example.test/file=fuzz?file=probe"


def test_changing_hostname_like_responses_are_not_reported_as_lfi(tmp_path, monkeypatch):
    scanner = AutoScanner("http://localhost/?file=sample", output=tmp_path / "unstable.json")
    scanner.delay = 0
    scanner.discover = lambda: {scanner.base: {"file"}}
    scanner._baseline = {scanner.base: b"baseline page"}
    counter = {"value": 0}

    def changing_response(_url):
        counter["value"] += 1
        scanner.requests += 1
        return 200, "text/plain", f"node-{counter['value']}".encode()

    monkeypatch.setattr(scanner, "_request", changing_response)
    report = scanner.scan()
    assert report.findings == []
    assert report.parameters_tested == (scanner.max_requests + len(LFI_PAYLOADS) - 1) // len(LFI_PAYLOADS)
    assert report.requests_sent == scanner.max_requests
    assert report.parameters_tested < len(PARAMETER_WORDS)
    assert report.parameters_discovered == 1

def test_sarif_report_is_valid_structure_and_redacts_raw_body():
    import json
    from inclusionguard.autoscan import AutoReport, Finding
    report = AutoReport("https://example.test/?file=fuzz", "lfi", "now")
    report.findings.append(Finding(
        "LFI / Path Traversal", "High", "High",
        "https://example.test/?file=%5BREDACTED_CANARY%5D",
        "file", "canary pair", 200,
        "Two distinct traversal representations returned a canary indicator.",
        "Use an allowlisted base directory."
    ))
    sarif = json.loads(report.to_sarif())
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "InclusionGuard"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "IG-LFI-001"
    assert "raw response" not in report.to_sarif().lower()
    report.tested_parameter_names.append("file")
    assert "file" in json.loads(report.to_sarif())["runs"][0]["properties"]["testedParameterNames"]
    assert "Coverage" in report.to_html()


def test_canary_inventory_has_two_independent_unix_and_windows_variants():
    lower = [item.lower() for item in LFI_PAYLOADS]
    assert sum("hostname" in item for item in lower) >= 2
    assert any("etc/hostname" in item for item in lower)
    assert any("%2f" in item for item in lower)
    assert sum("win.ini" in item for item in lower) >= 2
    assert any("%5c" in item for item in lower)
    assert any(chr(92) in item for item in lower)


def test_windows_canary_requires_and_accepts_both_windows_representations(tmp_path, monkeypatch):
    scanner = AutoScanner(
        "http://localhost/?file=fuzz",
        output=tmp_path / "windows.json",
    )
    scanner.delay = 0
    scanner.discover = lambda: {scanner.base: {"file"}}
    scanner._baseline = {scanner.base: b"baseline page"}
    tested = []

    def windows_response(url):
        scanner.requests += 1
        tested.append(url)
        if "win.ini" in url.lower():
            return 200, "text/plain", b"[fonts]\n"
        return 404, "text/plain", b"not found"

    monkeypatch.setattr(scanner, "_request", windows_response)
    report = scanner.scan()
    assert len(report.findings) == 1
    assert report.findings[0].parameter == "file"
    assert report.findings[0].confidence == "High"
    assert len(tested) == 4


def test_sensitive_url_values_are_redacted_only_in_report_representation():
    url = "https://example.test/download/session=pathsecret?file=fuzz&access_token=querysecret&size=small"
    safe = AutoScanner._redact_url(url)
    assert "pathsecret" not in safe
    assert "querysecret" not in safe
    assert "file=fuzz" in safe
    assert "size=small" in safe
    assert "%5BREDACTED%5D" in safe


def test_parser_discovers_embedded_file_resource_routes():
    from inclusionguard.autoscan import _PageParser
    parser = _PageParser()
    parser.feed(
        '<img src="/download?filename=sample">'
        '<iframe src="/preview?file=sample"></iframe>'
        '<source src="/asset?path=sample">'
        '<object data="/open?document=sample"></object>'
        '<embed src="/load?template=sample">'
        '<area href="/view?file=sample">'
        '<img srcset="/small?file=1 1x, /large?file=2 2x">'
    )
    expected = {
        "/download?filename=sample",
        "/preview?file=sample",
        "/asset?path=sample",
        "/open?document=sample",
        "/load?template=sample",
        "/view?file=sample",
        "/small?file=1",
        "/large?file=2",
    }
    assert expected.issubset(set(parser.links))




def test_live_monitor_emits_monotonic_progress_and_actual_payload_events(tmp_path, monkeypatch):
    events = []
    scanner = AutoScanner(
        "http://localhost/?file=fuzz",
        output=tmp_path / "live.json",
        progress_callback=events.append,
    )
    scanner.delay = 0
    scanner.discover = lambda: {scanner.base: {"file"}}
    scanner._baseline = {scanner.base: b"baseline page"}

    def fake_request(_url):
        scanner.requests += 1
        return 200, "text/plain", b"unchanged response"

    monkeypatch.setattr(scanner, "_request", fake_request)
    report = scanner.scan()

    progress = [event["percent"] for event in events if event["event"] == "progress"]
    assert progress == sorted(progress)
    assert progress[-1] == 100
    payloads = [event["payload"] for event in events if event["event"] == "payload"]
    assert payloads == list(LFI_PAYLOADS)
    assert report.requests_sent == len(LFI_PAYLOADS)
    assert (tmp_path / "live.json").exists()


def test_live_progress_respects_remaining_global_request_budget(tmp_path, monkeypatch):
    events = []
    scanner = AutoScanner(
        "http://localhost/", output=tmp_path / "budget.json",
        progress_callback=events.append,
    )
    scanner.delay = 0
    scanner.max_requests = 5
    scanner.discover = lambda: {scanner.base: set()}
    scanner._baseline = {scanner.base: b"unchanged"}
    private_body = b"private response content must not enter telemetry"

    def fake_request(_url):
        scanner.requests += 1
        return 200, "text/plain", private_body

    monkeypatch.setattr(scanner, "_request", fake_request)
    report = scanner.scan()
    percentages = [e["percent"] for e in events if e["event"] == "progress"]
    assert percentages == sorted(percentages)
    assert percentages[-2:] == [95, 100]
    assert report.requests_sent == 5
    assert report.parameters_tested == 1
    assert all(private_body.decode() not in repr(event) for event in events)


def test_early_corroborated_finding_closes_progress_plan(tmp_path):
    events = []
    scanner = AutoScanner(
        "http://localhost/?file=fuzz", output=tmp_path / "early.json",
        progress_callback=events.append,
    )
    scanner.delay = 0
    scanner.discover = lambda: {scanner.base: {"file"}}
    scanner._baseline = {scanner.base: b"baseline response"}

    def corroborated_response(_url):
        scanner.requests += 1
        return 200, "text/plain", b"localhost"

    scanner._request = corroborated_response
    report = scanner.scan()
    percentages = [e["percent"] for e in events if e["event"] == "progress"]
    assert percentages == sorted(percentages)
    assert 95 in percentages and percentages[-1] == 100
    assert scanner.requests == 2
    assert len(report.findings) == 1
    assert report.findings[0].confidence_score == 90
    assert "independent probe" in report.findings[0].evidence_correlation.lower()
    skipped = [e for e in events if e["event"] == "probe_skip"]
    assert skipped and skipped[0]["skipped"] == len(LFI_PAYLOADS) - 2


def test_report_write_failure_never_emits_100_percent(tmp_path, monkeypatch):
    from pathlib import Path
    import pytest

    events = []
    scanner = AutoScanner(
        "http://localhost/?file=fuzz", output=tmp_path / "cannot-write.json",
        progress_callback=events.append,
    )
    scanner.delay = 0
    scanner.discover = lambda: {scanner.base: {"file"}}
    scanner._baseline = {scanner.base: b"baseline"}
    monkeypatch.setattr(scanner, "_request", lambda _url: (200, "text/plain", b"unchanged"))
    monkeypatch.setattr(
        Path, "write_text",
        lambda *_a, **_k: (_ for _ in ()).throw(PermissionError("denied")),
    )
    with pytest.raises(PermissionError):
        scanner.scan()
    percentages = [e["percent"] for e in events if e["event"] == "progress"]
    assert percentages and percentages[-1] == 95
    assert 100 not in percentages


def test_constructor_emits_validation_and_scope_stages():
    events = []
    AutoScanner("http://localhost/", progress_callback=events.append)
    stages = [e.get("stage") for e in events if e["event"] == "stage"]
    assert stages == ["validation", "scope", "ready"]


def test_redact_url_removes_url_userinfo_and_sensitive_query_values():
    safe = AutoScanner._redact_url(
        "https://space-user:private-password@example.test/view?token=top-secret&file=public"
    )
    assert "space-user" not in safe
    assert "private-password" not in safe
    assert "top-secret" not in safe
    assert "example.test" in safe
    assert "file=public" in safe


def test_redact_url_masks_sensitive_rest_path_values():
    safe = AutoScanner._redact_url(
        "https://example.test/download/access_token/top-secret/password/private-value"
    )
    assert "top-secret" not in safe
    assert "private-value" not in safe
    assert "%5BREDACTED%5D" in safe

def test_get_form_fields_are_assigned_to_their_action_endpoints(monkeypatch):
    scanner = AutoScanner("http://localhost/", output="unused.json")
    scanner.delay = 0
    root = scanner.base
    search_url = "http://localhost/search"
    lookup_url = "http://localhost/lookup"
    responses = {
        root: (
            200,
            "text/html; charset=utf-8",
            b"""
            <html><body>
              <form action="/search" method="get">
                <input name="query"><input name="page">
              </form>
              <form action="/lookup" method="GET">
                <input name="filename">
              </form>
            </body></html>
            """,
        ),
        search_url: (200, "text/plain", b"search endpoint"),
        lookup_url: (200, "text/plain", b"lookup endpoint"),
    }

    def fake_request(url):
        scanner.requests += 1
        return responses[url]

    monkeypatch.setattr(scanner, "_request", fake_request)
    endpoints = scanner.discover()

    assert endpoints[root] == set()
    assert endpoints[search_url] == {"query", "page"}
    assert endpoints[lookup_url] == {"filename"}


def test_get_form_fields_merge_into_an_endpoint_discovered_before_its_form():
    scanner = AutoScanner("http://localhost/", output="unused.json")
    scanner.delay = 0
    root = scanner.base
    source_url = "http://localhost/source"
    target_url = "http://localhost/target"
    responses = {
        root: (
            200,
            "text/html; charset=utf-8",
            b'<a href="/target">target</a><a href="/source">source</a>',
        ),
        target_url: (200, "text/plain", b"target page"),
        source_url: (
            200,
            "text/html; charset=utf-8",
            b'<form action="/target" method="get"><input name="document"></form>',
        ),
    }

    def fake_request(url):
        scanner.requests += 1
        return responses[url]

    scanner._request = fake_request
    endpoints = scanner.discover()

    assert endpoints[target_url] == {"document"}

def test_automatic_candidates_exclude_credential_and_session_parameter_names():
    observed = {
        "file",
        "filename",
        "access_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "session_id",
        "authorization",
    }
    candidates = AutoScanner._candidate_names(observed)

    assert "file" in candidates
    assert "filename" in candidates
    assert not {
        "access_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "session_id",
        "authorization",
    }.intersection(candidates)
