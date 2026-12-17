# InclusionGuard Professional 3.0.0

![CI](https://github.com/Sp2ceT0ch/InclusionGuard/actions/workflows/ci.yml/badge.svg)

**Focused web parameter discovery, corroborated LFI canary verification, and bounded RFI candidate assessment.**

**Project maintainer:** [Sp2ceT0ch](https://github.com/Sp2ceT0ch)

InclusionGuard is a compact command-line security testing tool for developers and authorized security testers. Supply a URL. It discovers same-origin pages and candidate parameters, or point it at one exact parameter by assigning the literal value `fuzz` to **any parameter name you choose**. The name `image` used in some examples is illustrative only; it is not required or hard-coded.

> **Authorization required.** Use only on systems you own or have explicit written permission to assess. The tool asks for confirmation before sending test requests.

## What's new in 3.0.0?

- Advanced detection module with explicit confidence rationale and evidence correlation, integrated with the GET scanner.
- Payload Inspector for the built-in low-sensitivity canary inventory.
- Cooperative pause/resume/stop controls and a Tkinter desktop GUI with live scan events.
- SQLite scan history and optional PDF export (`pip install '.[pdf]'`).
- Opt-in plugin registry using the `inclusionguard.plugins` entry-point group.
- Separate JSON POST canary command requiring `--allow-post` and a second authorization confirmation.

## What's new in 2.3.1?

- Default-on live monitoring displays target validation, DNS/scope checks, discovery, actual low-sensitivity canaries, HTTP outcomes, and response analysis.
- Progress starts at 0%, respects the remaining request budget and early-stop decisions, and reaches 100% only after a successful report write.
- Raw response bodies are never printed in live output; credential-like URL values remain redacted.

## What's new in 2.3.0?

- Expanded automatic parameter checks to cover the full built-in candidate inventory within the global request budget.
- Separated observed parameters, candidate names, and parameters actually tested in the report.
- Require two distinct traversal representations to return matching canary-shaped evidence before reporting LFI.
- Reduced heuristic confidence for hostname-shaped responses and restricted that heuristic to text responses.
- Clarified what the automatic crawler does and does not discover.

- Generic explicit path parameter fuzzing: `/<parameter>=fuzz` selects whichever path parameter name you supply.
- Generic explicit query parameter fuzzing: `?<parameter>=fuzz` selects whichever query parameter name you supply.
- Parameter names are not restricted to `image`; examples include `file`, `filename`, `path`, `page`, `template`, `include`, `src`, and `image`.
- Focused mode: only explicitly marked parameters are tested; unrelated candidates are skipped.
- Safe URL encoding and preservation of other path/query components.
- Reports show which parameter was selected by the marker.
- Expanded regression tests, examples, and terminal/report output documentation.

## Installation

Python 3.10+; no third-party runtime dependencies.

### Debian / Ubuntu (.deb — recommended)

Download the architecture-independent `inclusionguard_3.0.0-1_all.deb` package from [GitHub Releases](https://github.com/Sp2ceT0ch/InclusionGuard/releases), then install it with APT:

```bash
sudo apt install ./inclusionguard_3.0.0-1_all.deb
inclusionguard --help
```

Remove it with `sudo apt remove inclusionguard`. See [Debian package installation](docs/INSTALL-DEB.md) for requirements and troubleshooting.

### Other Linux distributions / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

### Windows PowerShell
```powershell
py -3 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
```

## Quick start

```bash
inclusionguard --help
inclusionguard --payloads
inclusionguard --wordlists
inclusionguard --show-wordlist lfi-safe-canaries
inclusionguard --show-wordlist safe-endpoints
inclusionguard --url "https://staging.example.test/" --lfi --output reports/scan.html
```

The CLI exposes `--url`, `--help`, `--payloads`, `--inspect-payloads`, `--history`, `--wordlists`, `--lfi`, `--rfi`, `--output`, `--pdf-output`, and `--gui`. LFI is the default mode. LFI and RFI switches are mutually exclusive. The report format is selected by the output file extension (`.json`, `.html`, or `.sarif`); `--pdf-output` adds a separate PDF export when the optional dependency is installed.

## Explicit parameter fuzzing

The special value `fuzz` is a marker, not a payload. It tells InclusionGuard exactly which parameter value to replace with built-in low-sensitivity test values. **You choose the parameter name**; `image` is only an example. The marker works with arbitrary non-empty parameter names in both supported URL styles.

### 1. Path-style parameter

Input:
```text
https://example.com/filename=fuzz
```
Command:
```bash
inclusionguard --url "https://example.com/filename=fuzz" --lfi --output filename-fuzz.html
```
The scanner identifies the `filename` parameter in the path segment and tests only that parameter. Replace `filename` with any parameter name used by your application.

### 2. Nested path parameter, preserving query fields

```bash
inclusionguard --url "https://example.com/gallery/template=fuzz?size=small" --lfi --output gallery-image.json
```
Only `template` is replaced. The `/gallery/` route and `size=small` query value are preserved.

### 3. Query-string parameter

```bash
inclusionguard --url "https://example.com/view?file=fuzz&size=small" --lfi --output query-file.html
```
Only the `file` query parameter is tested; `size=small` is left unchanged.

### 4. Another parameter name

```bash
inclusionguard --url "https://example.com/download?document=fuzz" --lfi --output document-report.json
```

### 5. Automatic discovery without a marker

```bash
inclusionguard --url "https://staging.example.test/" --lfi --output auto-discovery.html
```
Without a marker, the scanner crawls a bounded number of same-origin pages, collecting URL query fields, anchor and embedded-resource routes (such as `img src` and `iframe src`), and GET-form field names before checking the built-in candidate list. Credential- and session-like parameter names (such as `access_token`, `client_secret`, `api_key`, and `session_id`) are excluded from automatic probing so their values are not overwritten.

### 6. Passive RFI candidate discovery

```bash
inclusionguard --url "https://staging.example.test/view?source=fuzz" --rfi --output rfi-candidates.json
```
RFI mode lists potential file/URL parameters only. It does not inject arbitrary external URLs, trigger callbacks, or claim RFI is verified.

## Command reference

| Argument | Purpose |
|---|---|
| `--help` | Show supported arguments |
| `--url URL` | Target URL |
| `--lfi` | Bounded LFI / path-traversal canary checks |
| `--rfi` | Passive RFI candidate discovery |
| `--payloads` | Print low-sensitivity built-in canaries |
| `--wordlists` | Print parameter-name candidates |
| `--show-wordlist NAME` | Print parameters, safe-endpoints, or lfi-safe-canaries |
| `--inspect-payloads` | Inspect built-in canaries without sending requests |
| `--history` | List local scan history |
| `--output FILE` | Save JSON, HTML, or SARIF |
| `--pdf-output FILE` | Export a PDF report (optional ReportLab dependency) |
| `--gui` | Launch the desktop GUI |
| `--no-live` | Disable live terminal monitoring for quiet automation |

The separate `inclusionguard-post-json` command requires a JSON template and the explicit `--allow-post` opt-in.

## Example terminal output

Illustrative example only; counts depend on the target response:

```text
$ inclusionguard --url "https://example.com/filename=fuzz" --lfi --output filename-fuzz.html
Confirm you own https://example.com/filename=fuzz or have explicit permission to test it? [y/N]: y
{
  "target": "https://example.com/filename=fuzz",
  "mode": "lfi",
  "pages_discovered": 1,
  "parameters_discovered": 1,
  "parameter_candidates": 1,
  "parameters_tested": 1,
  "tested_parameter_names": ["filename"],
  "requests_sent": 5,
  "findings": [],
  "notes": [
    "Explicit fuzz marker detected for: filename. Only those exact marker locations are tested.",
    "No repeatable low-sensitivity canary was observed. This does not prove the target is free of LFI/path-traversal vulnerabilities."
  ]
}
[+] Report saved: /work/image-fuzz.html
```

## Example finding output

Illustrative JSON schema, not a claim that example.com is vulnerable:

```json
{
  "type": "LFI / Path Traversal",
  "severity": "High",
  "confidence": "High",
  "url": "https://example.com/image=[REDACTED_CANARY]",
  "parameter": "filename",
  "payload_label": "low-sensitivity canary variant 1",
  "status_code": 200,
  "evidence": "Response contained a low-sensitivity OS canary indicator; response body was not stored.",
  "remediation": "Canonicalize paths, enforce an allowlisted base directory, reject traversal after decoding, and run with least privilege."
}
```

## InclusionGuard 3.0 platform features

### Desktop GUI and pause/resume

Install the project and run `inclusionguard-gui` or `inclusionguard --gui`. The desktop monitor displays live stages, payloads, HTTP outcomes, analysis, and progress. Pause and resume operate at safe request boundaries; Stop prevents the next request from being sent. Tkinter must be installed by the operating system.

### Payload Inspector and scan history

Run `inclusionguard --inspect-payloads` to inspect only the built-in canary inventory. Run `inclusionguard --history` to list recent local runs. SQLite history is stored at `~/.inclusionguard/history.sqlite3`; checkpoints intentionally exclude response bodies, cookies, and authorization values.

### JSON POST scanning (separate command)

POST can change application state. Use only an endpoint explicitly approved for POST testing, and provide a JSON object with exactly one value equal to `__INCLUSIONGUARD_PROBE__`. The tool sends one baseline plus at most four low-sensitivity canaries and never follows redirects or sends cookies/authentication headers.

```bash
inclusionguard-post-json --url https://staging.example.test/api --template post-template.json --allow-post
```

The command requires a separate interactive confirmation in addition to `--allow-post`. POST scanning is intentionally separate from the default GET crawler.

### PDF reports

Install the optional dependency with `python -m pip install '.[pdf]'`, then add `--pdf-output report.pdf` to a normal scan command.

### Plugin API

Plugins are Python entry points in the `inclusionguard.plugins` group. They must be explicitly allowlisted by the caller before loading. Events are filtered to exclude response bodies, cookies, authorization values, and headers. See `docs/V3-PLATFORM.md`.

## Report formats

- `.json`: machine-readable report for automation.
- `.html` / `.htm`: standalone report with summary metrics, findings, evidence descriptions, and remediation.
- `.sarif`: SARIF 2.1.0 output for code-scanning and CI integrations ([sample report](examples/sample-report.sarif)).
- PDF: optional export via `--pdf-output FILE` after installing `python -m pip install '.[pdf]'`.
- Other extensions are written as JSON.

## Safety boundaries

- Authorization confirmation is required.
- Default caps: 12 pages and 100 HTTP requests, with rate limiting, timeouts, and bounded response reads. The global request cap can stop a long candidate sweep early; the report distinguishes observed names from names actually tested.
- LFI probes use only low-sensitivity OS-identification canaries such as `/etc/hostname` and Windows `win.ini`.
- No password databases, private keys, application secrets, cloud metadata, log poisoning, file writes, code execution, or destructive tests.
- GET requests only; forms are discovered but never submitted. The crawler follows same-origin anchors and embedded-resource references, but does not inspect POST/JSON bodies, cookies, authorization headers, or JavaScript-generated routes.
- Cross-origin navigation and redirects are blocked.
- Raw response bodies and authorization cookies are not written to reports.
- Public hostnames resolving to private, loopback, link-local, multicast, or reserved addresses are blocked. Localhost is allowed for local test labs.

## Understanding results

A canary match is corroborated evidence requiring manual validation, not universal proof of exploitability. Hostname-shaped responses are treated as medium-confidence heuristics and must repeat identically across two distinct traversal representations. A negative result does not prove the application is secure. JavaScript-rendered routes, POST/JSON bodies, cookies, authorization headers, authenticated workflows, blind/time-based behavior, and application-specific routing are outside this compact automatic scanner's coverage.

## Legacy modules

PortSwigger Academy, CTF, and developer canary modules remain in the source tree with their own scope controls and regression tests.

## Development

```bash
python -m compileall -q inclusionguard tests
python -m pytest -q
python -m build
```
CI runs Python 3.10–3.13.

## Project layout

- `inclusionguard/autoscan.py` — automatic scanner, generic fuzz markers, corroborated canary checks, report models
- `inclusionguard/cli.py` — compact CLI
- `inclusionguard/scanner.py` — scoped canary engine
- `inclusionguard/academy.py` — PortSwigger Academy profiles
- `inclusionguard/ctf.py` — bounded CTF helper
- `inclusionguard/reporting.py` — escaped HTML reporting
- `inclusionguard/detection.py` — evidence correlation and confidence scoring
- `inclusionguard/history.py` — SQLite history and pause/resume/stop control
- `inclusionguard/plugins.py` — opt-in plugin registry
- `inclusionguard/postscan.py` — explicit JSON POST scanning
- `inclusionguard/gui.py` — Tkinter desktop interface
- `inclusionguard/pdf_reports.py` — optional PDF reporting
- `tests/` — regression and local integration tests

MIT License. See [LICENSE](LICENSE). Project maintenance and release coordination: **Sp2ceT0ch**.


## Live scan monitor

Live scan monitoring is enabled by default. It displays discovery activity, actual canary payloads, HTTP outcomes, response-analysis events, findings, and a progress bar that reaches 100% after the report is saved. Use `--no-live` to disable the monitor in automation. See [Live Scan Monitor](docs/LIVE-MONITOR.md) for details.


## Bundled wordlists and provenance

InclusionGuard ships compact, reviewable wordlists under inclusionguard/data/:
- inclusion-parameters.txt: candidate parameter names only.
- safe-endpoints.txt: conservative same-origin discovery routes; not automatically requested by the default scan.
- lfi-safe-canaries.txt: 12 traversal/encoding representations that resolve only to the low-sensitivity Unix hostname or Windows win.ini canary paths. No password databases, private keys, application configuration files, cloud metadata, log files, write probes, or code-execution payloads are included.

Inspect lists without network requests:

    inclusionguard --wordlists
    inclusionguard --show-wordlist parameters
    inclusionguard --show-wordlist safe-endpoints
    inclusionguard --show-wordlist lfi-safe-canaries

The lists are an original, deliberately narrowed selection informed by public testing references, not a wholesale copy of third-party payload databases. See OWASP WSTG File Inclusion at https://wstg.owasp.org/latest/11-Injection/05.1-File_Inclusion/ and Directory Traversal and File Include at https://wstg.owasp.org/latest/09-Authorization/01-Directory_Traversal_File_Include/ for methodology. SecLists at https://github.com/danielmiessler/SecLists is a widely used public MIT-licensed security-testing wordlist project; InclusionGuard does not redistribute its full payload collections.


### Optional trusted plugins

List installed plugin entry points without executing them:

    inclusionguard --list-plugins

Load a specific installed plugin only when you trust its publisher and code:

    inclusionguard --url "https://your-authorized-lab.example/view?file=fuzz" --plugin my-plugin

Multiple plugins may be explicitly selected by repeating `--plugin NAME`. Plugins are ordinary Python code and run with the permissions of the current user; do not install or load untrusted plugins. No plugin is loaded by default.
