# InclusionGuard 3.0 Platform Guide

## Architecture

The 3.0 platform keeps the original autoscan.py GET crawler and scanner.py engine intact. New capabilities are split into modules so the core CLI remains dependency-light.

- detection.py: baseline-aware canary indicators, evidence objects, confidence rationale, and multi-probe correlation.
- payload_inspector.py: read-only metadata for the built-in low-sensitivity payload inventory. Arbitrary payload injection is rejected.
- history.py: SQLite scan history, metadata-only checkpoints, and thread-safe cooperative pause/resume/stop controls. Completed history entries are immutable: checkpoint attempts cannot revert them to paused/interrupted, and a second finish cannot overwrite their summary.
- plugins.py: explicit plugin registration and opt-in discovery through the inclusionguard.plugins Python entry-point group.
- postscan.py: separate JSON POST canary workflow. It requires both the --allow-post switch and interactive authorization, uses one baseline plus at most four built-in canaries, blocks redirects, rejects non-public DNS targets except localhost labs, and does not persist response bodies.
- gui.py: Tkinter desktop front-end that runs the existing scanner and exposes live telemetry, Pause, Resume, and Stop.
- pdf_reports.py: optional ReportLab PDF export.

## Commands

    inclusionguard --inspect-payloads
    inclusionguard --history
    inclusionguard-gui
    inclusionguard --gui
    inclusionguard --url 'https://staging.example.test/?file=fuzz' --output report.html --pdf-output report.pdf
    inclusionguard-post-json --url https://staging.example.test/api --template post-template.json --allow-post

Example post-template.json:

    {
      "file": "__INCLUSIONGUARD_PROBE__"
    }

POST is a separate command because a POST endpoint can mutate application state even when the test value is a low-sensitivity canary. Do not use it on production endpoints unless the endpoint owner explicitly approves the test.

## Python APIs

    from inclusionguard.history import ScanControl
    from inclusionguard.autoscan import AutoScanner

    control = ScanControl()
    scanner = AutoScanner(
        "https://staging.example.test/?file=fuzz",
        control=control,
    )
    # Call control.pause(), control.resume(), or control.stop() from another thread.
    report = scanner.scan()

pause() takes effect at the next safe request boundary; resume() continues the same in-process scan; stop() raises ScanStopped at the next boundary. A stopped scan is not silently restarted from the beginning. The checkpoint loop re-checks the state after every event wake-up, preventing a pause/resume race from allowing a request to slip through the pause boundary.

## Plugin contract

Declare a Python package entry point:

    [project.entry-points."inclusionguard.plugins"]
    example = "my_plugin:Plugin"

A plugin class exposes name, version, and on_event(event). Register or load only explicitly allowlisted names through the scanner instance: scanner.plugin_manager.register(plugin) or scanner.plugin_manager.load(["example"]). Scanner lifecycle, payload, request, analysis, finding, and progress events are delivered to registered plugins. Plugin events exclude raw response bodies, cookies, authorization values, and headers.

## Persistence and privacy

SQLite history stores target URLs after credential-like values have been redacted, scan status, timestamps, summaries, and a narrow allowlist of checkpoint fields. It does not store raw response bodies, cookies, authorization headers, or full request headers. PDF, HTML, JSON, and SARIF reports also avoid raw response-body storage.

## Current limitations

- GUI requires Tkinter from the operating system.
- PDF export requires pip install '.[pdf]'.
- JSON POST scanning is intentionally separate from the default crawler and supports one explicitly marked JSON field per invocation.
- Pause/resume is cooperative and in-process. Restarting the application does not reconstruct an active HTTP session; only metadata checkpoints are persisted.
- Plugins are opt-in and run in-process. Only install trusted plugins.


## Bundled wordlists

The package includes parameter-name candidates, conservative route candidates, and 12 LFI traversal/encoding representations. Each LFI template resolves only to etc/hostname or Windows/win.ini, never credential stores, private keys, application secrets, cloud metadata, or executable/logging targets.

Inspect lists without sending requests:

    inclusionguard --wordlists
    inclusionguard --show-wordlist parameters
    inclusionguard --show-wordlist safe-endpoints
    inclusionguard --show-wordlist lfi-safe-canaries

The curated lists are original and use OWASP WSTG methodology as guidance. SecLists is cited as a public MIT-licensed reference project, but its full payload collections are not copied into this repository.

Automatic parameter discovery excludes credential- and session-like names (for example `access_token`, `client_secret`, `api_key`, and `session_id`) so the scanner does not overwrite those values during broad automatic checks. Explicit `fuzz` markers remain limited to the exact location deliberately selected by the operator.


### Explicit plugin loading

Use `inclusionguard --list-plugins` to inspect installed entry points without importing them. During an authorized scan, select trusted plugins with `--plugin NAME`; repeat the option for multiple plugins. Plugin code executes with the current user's permissions, so only load plugins from trusted publishers. The default behavior loads none.
