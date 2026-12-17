import json
import urllib.parse
import pytest

from inclusionguard.detection import AdvancedDetectionEngine
from inclusionguard.history import ScanControl, ScanHistory, ScanStopped
from inclusionguard.payload_inspector import inspect_payloads
from inclusionguard.plugins import PluginManager
from inclusionguard.postscan import JsonPostProbe, PostResult, scan_json_template
from inclusionguard.wordlists import load_lfi_payloads, load_wordlist
from inclusionguard.autoscan import AutoScanner


def test_payload_inspector_only_accepts_builtin_canaries():
    info = inspect_payloads()
    assert len(info) == 12
    assert all(item.risk == "Low" for item in info)
    assert any(item.encoding == "URL-encoded" for item in info)
    with pytest.raises(ValueError):
        inspect_payloads(["../../etc/passwd"])


def test_detection_engine_uses_baseline_and_exposes_confidence_rationale():
    engine = AdvancedDetectionEngine()
    assert not engine.analyze(b"same", b"same", "text/plain").detected
    result = engine.analyze(b"[fonts]", b"normal page", "text/plain")
    assert result.detected and result.confidence >= 65
    assert result.evidence[0].response_hash


def test_evidence_correlation_caps_single_response():
    engine = AdvancedDetectionEngine()
    one = engine.analyze(b"localhost", b"baseline", "text/plain")
    result = engine.correlate([one])
    assert result.detected
    assert result.confidence <= 65
    two = engine.analyze(b"localhost", b"baseline", "text/plain")
    confirmed = engine.correlate([one, two])
    assert confirmed.confidence >= 90


def test_history_checkpoint_resume_and_summary(tmp_path):
    history = ScanHistory(tmp_path / "history.sqlite3")
    scan_id = history.create("https://example.test", "lfi")
    history.checkpoint(scan_id, {"completed_items": [1], "pending_items": [2], "progress": 40,
                                 "authorization": "never-store", "response_body": "secret"})
    resumed = history.resumable(scan_id)
    assert resumed["checkpoint"]["progress"] == 40
    assert "authorization" not in resumed["checkpoint"]
    assert "response_body" not in resumed["checkpoint"]
    history.finish(scan_id, {"findings": 0})
    assert history.get(scan_id)["status"] == "completed"
    with pytest.raises(ValueError):
        history.resumable(scan_id)


def test_completed_history_records_cannot_be_rewound_or_rewritten(tmp_path):
    history = ScanHistory(tmp_path / "immutable-history.sqlite3")
    scan_id = history.create("https://example.test", "lfi")
    history.finish(scan_id, {"findings": 1, "requests_sent": 4})

    original = history.get(scan_id)
    with pytest.raises(ValueError, match="immutable"):
        history.checkpoint(scan_id, {"progress": 10}, status="interrupted")
    with pytest.raises(ValueError, match="already completed"):
        history.finish(scan_id, {"findings": 99, "requests_sent": 500})

    current = history.get(scan_id)
    assert current["status"] == "completed"
    assert current["summary"] == original["summary"]
    assert current["updated_at"] == original["updated_at"]


def test_history_updates_unknown_ids_still_raise_key_error(tmp_path):
    history = ScanHistory(tmp_path / "missing-history.sqlite3")
    with pytest.raises(KeyError):
        history.checkpoint(404, {"progress": 10}, status="paused")
    with pytest.raises(KeyError):
        history.finish(404, {"findings": 0})


def test_scan_control_pause_resume_stop():
    control = ScanControl()
    control.pause()
    assert control.state == "paused"
    control.resume()
    assert control.checkpoint()["state"] == "running"
    assert control.state == "running"
    control.stop()
    with pytest.raises(ScanStopped):
        control.checkpoint()


def test_scan_control_rechecks_pause_after_event_wakeup_race():
    control = ScanControl()

    class RacingEvent:
        def __init__(self):
            self.wait_calls = 0

        def wait(self):
            self.wait_calls += 1
            if self.wait_calls == 1:
                # Simulate pause landing after Event.wait() wakes but before
                # checkpoint() acquires the state lock.
                control.pause()
            elif self.wait_calls == 2:
                # Resume during the next wait so this regression test cannot
                # hang while still proving checkpoint() re-checks the state.
                control.resume()
            return True

        def clear(self):
            pass

        def set(self):
            pass

    racing_event = RacingEvent()
    control._resume_event = racing_event

    result = control.checkpoint()

    assert racing_event.wait_calls == 2
    assert result["state"] == "running"
    assert result["should_pause"] is False
    assert control.state == "running"


def test_plugin_registry_redacts_sensitive_event_fields():
    manager = PluginManager()
    seen = []
    class Plugin:
        name = "test-plugin"
        version = "1"
        def on_event(self, event): seen.append(event)
    manager.register(Plugin())
    assert manager.emit({"event": "request", "response_body": "secret", "status": 200}) == []
    assert "response_body" not in seen[0]
    assert seen[0]["status"] == 200


def test_post_json_requires_opt_in_and_exact_marker(monkeypatch):
    with pytest.raises(PermissionError):
        JsonPostProbe("https://example.test/api")
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(None, None, None, None, ("127.0.0.1", 0))])
    probe = JsonPostProbe("http://localhost/api", allow_post=True)
    with pytest.raises(ValueError):
        probe.send({"file": "ordinary"}, "../../../../../../../../etc/hostname")
    with pytest.raises(ValueError):
        probe.send({"file": JsonPostProbe.MARKER, "other": JsonPostProbe.MARKER},
                   "../../../../../../../../etc/hostname")



def test_json_post_scan_correlates_bounded_canary_results(monkeypatch):
    calls = []
    def fake_init(self, target, allow_post=False, timeout=5):
        self.target = target
        self.timeout = timeout
    def fake_send(self, template, canary):
        calls.append(canary)
        if canary == self.BASELINE:
            return PostResult(200, "text/plain", 8, body=b"baseline")
        return PostResult(200, "text/plain", 9, body=b"localhost")
    monkeypatch.setattr(JsonPostProbe, "__init__", fake_init)
    monkeypatch.setattr(JsonPostProbe, "send", fake_send)
    result = scan_json_template("https://example.test/api", {"file": JsonPostProbe.MARKER}, allow_post=True)
    assert len(calls) == 5
    assert result["requests_sent"] == 5
    assert result["parameter"] == "file"
    assert result["findings"][0]["confidence_score"] >= 90
    assert result["findings"][0]["response_bodies_stored"] is False


def test_pdf_report_is_created_when_optional_dependency_is_available(tmp_path):
    pytest.importorskip("reportlab")
    from inclusionguard.pdf_reports import write_pdf_report
    path = write_pdf_report({"target": "https://example.test", "findings": []}, tmp_path / "report.pdf")
    assert path.is_file()
    assert path.read_bytes().startswith(b"%PDF")



def test_correlation_rejects_unrelated_indicators():
    engine = AdvancedDetectionEngine()
    marker = engine.analyze(b"[fonts]", b"baseline", "text/plain")
    hostname = engine.analyze(b"localhost", b"baseline", "text/plain")
    result = engine.correlate([marker, hostname])
    assert result.confidence <= 65



def test_plugins_receive_real_scanner_events_without_response_bodies():
    from inclusionguard.autoscan import AutoScanner
    scanner = AutoScanner("http://localhost/")
    seen = []
    class Plugin:
        name = "scanner-events"
        version = "1"
        def on_event(self, event):
            seen.append(event)
    scanner.plugin_manager.register(Plugin())
    scanner._emit("analysis", "unit event", status=200, response_body=b"private")
    assert seen[0]["status"] == 200
    assert "response_body" not in seen[0]


def test_history_redacts_sensitive_target_values(tmp_path):
    history = ScanHistory(tmp_path / "history.sqlite3")
    scan_id = history.create("https://example.test/?access_token=secret-value", "lfi")
    assert "secret-value" not in history.get(scan_id)["target"]


def test_bundled_wordlists_are_loaded_and_lfi_entries_are_canary_bounded():
    parameters = load_wordlist("parameters")
    endpoints = load_wordlist("safe-endpoints")
    payloads = load_lfi_payloads()
    assert len(parameters) >= 20
    assert "/" in endpoints
    assert len(payloads) == 12
    assert all(("etc/hostname" in item) or ("Windows/win.ini" in item) for item in payloads)
    assert not any(token in item.lower() for item in payloads for token in ("passwd", "shadow", "id_rsa", "wp-config", "authorized_keys"))


def test_wordlist_loader_rejects_unknown_names():
    with pytest.raises(ValueError):
        load_wordlist("../outside.txt")


def test_query_parameter_replacement_preserves_duplicate_values():
    source = "https://example.test/view?file=keep&file=fuzz&file=also-keep"
    updated = AutoScanner._set_query_marker(source, "file", "../../etc/hostname")
    values = [value for key, value in urllib.parse.parse_qsl(urllib.parse.urlsplit(updated).query) if key == "file"]
    assert values == ["keep", "../../etc/hostname", "also-keep"]


def test_automatic_query_parameter_replacement_preserves_duplicates():
    source = "https://example.test/view?file=first&file=second"
    updated = AutoScanner._set_param(source, "file", "CANARY")
    values = [value for key, value in urllib.parse.parse_qsl(urllib.parse.urlsplit(updated).query) if key == "file"]
    assert values == ["CANARY", "second"]


def test_plugin_manager_loads_only_explicitly_named_plugins(monkeypatch):
    from types import SimpleNamespace
    from inclusionguard import plugins as plugin_module
    seen = []
    class Plugin:
        name = "safe-test"
        version = "1"
        def on_event(self, event):
            seen.append(event)
    class Entry:
        name = "safe-test"
        value = "tests:Plugin"
        def load(self):
            return Plugin
    class Entries(list):
        def select(self, group):
            assert group == "inclusionguard.plugins"
            return self
    monkeypatch.setattr(plugin_module, "entry_points", lambda: Entries([Entry()]))
    manager = PluginManager()
    assert manager.load() == []
    assert manager.load(["safe-test"]) == ["safe-test"]
    manager.emit({"event": "test", "status": 200})
    assert seen[0]["event"] == "test"
    with pytest.raises(ValueError):
        manager.load(["not-installed"])


def test_json_post_url_normalizes_scheme_and_rejects_invalid_port(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(None, None, None, None, ("127.0.0.1", 0))])
    probe = JsonPostProbe("HTTP://localhost/api", allow_post=True)
    assert probe.target == "http://localhost/api"
    with pytest.raises(ValueError):
        JsonPostProbe("http://localhost:99999/api", allow_post=True)
