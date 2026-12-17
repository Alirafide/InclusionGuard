import io

from inclusionguard.autoscan import LFI_PAYLOADS
from inclusionguard.monitor import ConsoleMonitor


def test_monitor_starts_at_zero_and_displays_payload_and_completion():
    stream = io.StringIO()
    monitor = ConsoleMonitor("https://example.test/?file=fuzz", stream=stream)
    monitor.start()
    monitor({
        "event": "payload",
        "message": "Executing canary",
        "payload_index": 1,
        "payload_total": len(LFI_PAYLOADS),
        "payload": LFI_PAYLOADS[0],
    })
    monitor({"event": "progress", "percent": 100})
    monitor({
        "event": "complete",
        "requests": 5,
        "pages": 2,
        "parameters_tested": 1,
        "findings": 0,
        "report": "/tmp/report.json",
    })
    output = stream.getvalue()
    assert "LIVE SCAN MONITOR" in output
    assert "0%" in output
    assert LFI_PAYLOADS[0] in output
    assert "100%" in output
    assert "Scan finished" in output


def test_monitor_redacts_sensitive_target_values():
    stream = io.StringIO()
    monitor = ConsoleMonitor("https://example.test/?access_token=do-not-print", stream=stream)
    monitor.start()
    assert "do-not-print" not in stream.getvalue()
    assert "REDACTED" in stream.getvalue()


def test_monitor_displays_current_project_version():
    import inclusionguard
    stream = io.StringIO()
    monitor = ConsoleMonitor("https://example.test/", stream=stream)
    monitor.start()
    assert f"INCLUSIONGUARD v{inclusionguard.__version__}" in stream.getvalue()


def test_monitor_failure_does_not_fake_completion():
    stream = io.StringIO()
    monitor = ConsoleMonitor("https://example.test/", stream=stream)
    monitor.start()
    monitor({"event": "progress", "percent": 45})
    monitor.fail("report could not be written")
    output = stream.getvalue()
    assert "[FAILED]" in output
    assert "stopped at 45%" in output
    assert "[####################] 100%" not in output


def test_cli_shows_monitor_before_asking_for_authorization(monkeypatch, capsys):
    from inclusionguard.cli import main
    seen_before_prompt = {}

    def decline_authorization(_prompt):
        seen_before_prompt["output"] = capsys.readouterr().out
        return "n"

    monkeypatch.setattr("builtins.input", decline_authorization)
    assert main(["--url", "http://localhost/"]) == 2
    assert "LIVE SCAN MONITOR" in seen_before_prompt["output"]
    assert "0%" in seen_before_prompt["output"]
    remaining_output = capsys.readouterr().out
    assert "[FAILED]" in remaining_output
    assert "Authorization not confirmed" in remaining_output


def test_monitor_redacts_embedded_url_credentials_before_validation():
    stream = io.StringIO()
    monitor = ConsoleMonitor(
        "https://space-user:private-password@example.test/?token=top-secret",
        stream=stream,
    )
    monitor.start()
    output = stream.getvalue()
    assert "space-user" not in output
    assert "private-password" not in output
    assert "top-secret" not in output
    assert "example.test" in output


def test_cli_reports_malformed_url_without_traceback(monkeypatch, capsys):
    from inclusionguard.cli import main
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    assert main(["--url", "http://[invalid"]) == 2
    error = capsys.readouterr().err
    assert "[!]" in error
    assert "Invalid" in error or "IPv6" in error
