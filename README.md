# InclusionGuard Professional 2.1.0

**Automatic, bounded LFI / Path Traversal assessment with passive RFI candidate discovery.**

InclusionGuard helps developers and authorized security testers identify file-inclusion risk. Supply one HTTP(S) URL; it discovers a limited number of same-origin pages and parameters, runs low-sensitivity checks, and creates a JSON or HTML report.

> **Authorization required.** Only scan systems you own or have explicit written permission to assess. The scanner asks for confirmation before sending requests.

## Quick start

Python 3.10+ is required. Runtime has no third-party dependencies.

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

### Windows PowerShell
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
```

## Run

```bash
inclusionguard --help
inclusionguard --payloads
inclusionguard --wordlists
inclusionguard --url "https://staging.example.test/" --lfi --output reports/lfi.html
inclusionguard --url "https://staging.example.test/" --rfi --output reports/rfi.json
```

The compact CLI exposes only `--url`, `--help`, `--payloads`, `--wordlists`, `--lfi`, `--rfi`, and `--output`. LFI is the default mode if neither scan switch is provided. LFI and RFI switches are mutually exclusive.

## Automatic workflow

1. Validate the HTTP(S) URL and pin the scan to its exact scheme, host, and port.
2. Resolve the hostname and block non-public destinations except localhost lab targets.
3. Crawl a limited number of same-origin HTML pages; ignore cross-origin links and redirects.
4. Collect query-string and GET-form parameter names, then supplement them with a built-in parameter wordlist.
5. Run bounded GET-only LFI canary checks.
6. Compare responses against baselines and report narrow indicators without storing raw response bodies.
7. Save JSON or escaped standalone HTML with evidence, request counts, notes, and remediation advice.

## Safety boundaries

- Default caps: 12 pages and 100 HTTP requests, with rate limiting, timeout, and bounded response reads.
- Built-in LFI probes are restricted to low-sensitivity OS-identification canaries such as `/etc/hostname` and Windows `win.ini`.
- No password databases, private keys, application secrets, cloud metadata, log poisoning, file writes, code execution, or destructive tests.
- GET requests only; forms are discovered but never submitted.
- Cross-origin navigation and redirects are blocked.
- Reports do not include raw response bodies or authorization cookies.
- Public hostnames resolving to private, loopback, link-local, multicast, or reserved addresses are blocked. Localhost is allowed for local test labs.

## RFI limitation

`--rfi` currently performs **passive candidate discovery only**. It lists parameters that may carry file or URL values; it does not inject arbitrary remote URLs, trigger callbacks, or claim that RFI is verified. Active RFI verification requires a unique HTTPS canary controlled by the tester and a separately scoped workflow.

## Understanding results

A canary match is evidence that needs manual validation, not proof of exploitability in every context. A negative result does not prove the application is secure. JavaScript-rendered routes, POST/JSON bodies, authenticated workflows, blind/time-based behavior, and application-specific routing are not covered by the automatic CLI.

## Legacy modules

The existing PortSwigger Academy, CTF, and developer canary modules remain in the source tree with their own scope controls and regression tests. The top-level CLI is intentionally simplified.

## Development

```bash
python -m compileall -q inclusionguard tests
python -m pytest -q
python -m build
```

CI runs compilation, tests, and package builds across Python 3.10–3.13.

## Project layout

- `inclusionguard/autoscan.py` — automatic scanner and report models
- `inclusionguard/cli.py` — compact CLI
- `inclusionguard/scanner.py` — scoped canary verification engine
- `inclusionguard/academy.py` — PortSwigger Academy profiles
- `inclusionguard/ctf.py` — bounded CTF helper mode
- `inclusionguard/reporting.py` — escaped HTML reports
- `tests/` — regression and local integration tests

MIT License. See [LICENSE](LICENSE).
