from __future__ import annotations

import json
import threading
import time

import pytest

from inclusionguard.advanced import Evidence, AdvancedDetectionEngine, correlate_evidence, confidence_score
from inclusionguard.control import ScanControl, ScanCancelled
from inclusionguard.history import ScanHistory
from inclusionguard.payloads import PayloadInspector
from inclusionguard.plugins import PluginManager
from inclusionguard.postscan import _replace_json_path


def test_payload_inspector_exposes_only_existing_low_risk_inventory():
    items = PayloadInspector.inventory()
    assert len(items) == 4
    assert all(item.risk == "low" for item in items)
    assert PayloadInspector.inspect(1).value == items[0].value
    with pytest.raises(IndexError):
        PayloadInspector.inspect(999)


def test_evidence_correlation_requires_two_distinct_matching_variants():
    one = Evidence("hostname-like canary content", "Medium", "same-hash", "1", 200, "text/plain")
    two = Evidence("hostname-like canary content", "Medium", "same-hash", "2", 200, "text/plain")
    assert not correlate_evidence([one]).confirmed
    result = confidence_score([one, two])
    assert result.confirmed
    assert result.confidence_score == 78
    assert result.confidence_label == "Medium"
    mismatch = Evidence("different signal", "High", "different-hash", "3", 200, "text/plain")
    assert not correlate_evidence([one, mismatch]).confirmed


def test_advanced_detector_does_not_keep_response_body():
    engine = AdvancedDetectionEngine()
    evidence = engine.inspect(b"node-01", b"baseline", "text/plain", "variant-1", 200)
    assert evidence is not None
    assert not hasattr(evidence, "response_body")
    assert evidence.response_fingerprint


def test_scan_control_pause_resume_and_cancel():
    control = ScanControl()
    control.pause()
    finished = threading.Event()

    def worker():
        control.wait_if_paused()
        finished.set()

    thread = threading.Thread(target=worker)
    thread.start()
    time.sleep(0.03)
    assert not finished.is_set()
    control.resume()
    thread.join(timeout=1)
    assert finished.is_set()
    control.cancel()
    with pytest.raises(ScanCancelled):
        control.wait_if_paused()


def test_checkpoint_is_atomic_and_target_bound(tmp_path):
    control = ScanControl()
    path = control.save_checkpoint(tmp_path / "state.json", target="https://example.test/",
                                  requests_sent=4, completed_items=2, report_path="report.json")
    state = ScanControl.load_checkpoint(path, expected_target="https://example.test/")
    assert state["requests_sent"] == 4
    assert state["resumable"] is False
    with pytest.raises(ValueError):
        ScanControl.load_checkpoint(path, expected_target="https://other.test/")


def test_history_round_trip_and_metadata_only_listing(tmp_path):
    history = ScanHistory(tmp_path / "history.sqlite3")
    identifier = history.add({
        "target": "https://example.test/?file=%5BREDACTED%5D",
        "mode": "lfi", "requests_sent": 3, "findings": [],
        "notes": ["raw bodies are excluded"],
    })
    assert history.get(identifier)["requests_sent"] == 3
    assert history.list()[0]["id"] == identifier


def test_history_rejects_raw_response_fields(tmp_path):
    history = ScanHistory(tmp_path / "history.sqlite3")
    with pytest.raises(ValueError):
        history.add({"target": "https://example.test/", "response_body": "private"})


def test_plugins_are_not_loaded_without_explicit_opt_in():
    manager = PluginManager()
    manager.register("test", type("Plugin", (), {"after_scan": lambda self, ctx: ctx["ok"]})())
    assert manager.discover(enabled=False) == ["test"]
    assert manager.call_hook("after_scan", {"ok": True}) == [True]


def test_json_path_replacement_is_non_mutating_and_limited_to_existing_scalar():
    source = {"file": "original", "meta": {"asset": "old"}, "keep": 1}
    changed = _replace_json_path(source, "meta.asset", "safe-canary")
    assert source["meta"]["asset"] == "old"
    assert changed["meta"]["asset"] == "safe-canary"
    assert changed["keep"] == 1
    with pytest.raises(ValueError):
        _replace_json_path(source, "meta.missing", "x")
    with pytest.raises(ValueError):
        _replace_json_path(source, "meta", "x")


def test_pdf_export_creates_nonempty_file(tmp_path):
    pytest.importorskip("reportlab")
    from inclusionguard.pdf_report import write_pdf_report
    output = write_pdf_report({
        "target": "https://example.test/", "mode": "lfi",
        "requests_sent": 2, "findings": [],
    }, tmp_path / "report.pdf")
    assert output.is_file()
    assert output.read_bytes().startswith(b"%PDF")



def test_json_post_scan_sends_bounded_same_origin_requests_and_correlates(tmp_path, monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from inclusionguard.autoscan import AutoScanner
    from inclusionguard.postscan import scan_json_post

    seen = []
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.command, self.path, self.headers.get("Content-Type")))
            size = int(self.headers.get("Content-Length", "0"))
            document = json.loads(self.rfile.read(size))
            assert document["file"].startswith("..")
            body = b"node-01"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(AutoScanner, "_check_dns_scope", lambda self, host: None)
    try:
        scanner = AutoScanner(f"http://127.0.0.1:{server.server_port}/api", output=tmp_path / "post.json")
        scanner.delay = 0
        scanner._baseline = {scanner.base: b"baseline"}
        findings = scan_json_post(scanner, {"file": "original", "keep": 1}, "file", baseline=b"baseline")
        assert len(seen) == 4
        assert all(method == "POST" for method, _, _ in seen)
        assert all(ctype == "application/json" for _, _, ctype in seen)
        assert findings and findings[0]["confidence_score"] >= 78
        assert scanner.requests == len(seen)
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()



def test_autoscanner_integrates_post_json_findings_into_final_report(tmp_path, monkeypatch):
    from inclusionguard.autoscan import AutoScanner

    scanner = AutoScanner("http://localhost/?file=fuzz", output=tmp_path / "integrated.json")
    scanner.delay = 0
    scanner.discover = lambda: {scanner.base: {"file"}}
    scanner._baseline = {scanner.base: b"baseline"}

    def fake_get(_url):
        scanner.requests += 1
        return 200, "text/plain", b"unchanged"

    monkeypatch.setattr(scanner, "_request", fake_get)

    def fake_post(_scanner, _document, key_path, *, baseline=b""):
        assert key_path == "file"
        assert baseline == b"baseline"
        scanner.requests += 1
        return [{
            "type": "LFI / Path Traversal (JSON POST)", "severity": "Medium",
            "confidence": "Medium", "confidence_score": 78,
            "url": scanner._redact_url(scanner.base), "parameter": key_path,
            "payload_label": "two variants", "status_code": 200,
            "evidence": "correlated", "remediation": "validate",
        }]

    monkeypatch.setattr("inclusionguard.postscan.scan_json_post", fake_post)
    report = scanner.scan(post_json={"file": "original"}, json_key="file")
    assert report.requests_sent == 5
    assert report.parameters_tested == 1
    assert "file" in report.tested_parameter_names
    assert report.findings[0].confidence_score == 78
    assert (tmp_path / "integrated.json").exists()
