# Changelog

## 2.1.0 — 2026-12-17

- Hardened URL parsing against malformed ports and embedded URL credentials.
- Hardened same-origin checks to reject credential-bearing and malformed discovered URLs.
- Prioritized parameters actually observed during crawling so generic wordlist guesses cannot starve discovered endpoints.
- Added graceful Ctrl+C handling to stop scanning cleanly.
- Reworked documentation with complete install, usage, scope, safety, report, and troubleshooting guidance.
- Added CI coverage for supported Python versions and package build checks.
- Preserved Academy, CTF, developer scanner, and reporting modules and their regression tests.

## 2.0.0

- Added a compact automatic LFI/RFI-candidate CLI.
- Added same-origin page and parameter discovery.
- Added bounded low-sensitivity LFI canary checks and JSON/HTML reporting.
- Added explicit authorization confirmation and conservative network/request limits.

## 1.4.0

- Added escaped standalone HTML reports for the existing scanner modes.
