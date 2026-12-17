# Changelog

## 3.0.0
- Add advanced canary detection, evidence correlation, and transparent confidence scoring to the existing GET scanner.
- Add Payload Inspector for the built-in low-sensitivity canary set.
- Add cooperative pause/resume/stop checkpoints and a Tkinter desktop GUI with live telemetry.
- Add SQLite scan history with metadata-only checkpoints.
- Add an opt-in Python entry-point plugin registry with telemetry filtering.
- Add optional PDF export through the reportlab extra.
- Add a separate JSON POST canary command, requiring explicit opt-in and a second authorization confirmation; no redirects, cookies, or auth headers.
- Keep the existing CLI, same-origin GET scanner, live monitor, SARIF/HTML/JSON output, and Debian packaging.

# Changelog

## 2.3.1
- Add default-on live monitoring for validation, DNS/scope checks, discovery, actual canary payloads, HTTP results, analysis, and findings.
- Make progress monotonic and budget-aware, including early stopping after corroborated evidence.
- Reserve 100% for successful report writes; failed report writes remain incomplete.
- Show the current project version in the monitor and synchronize CLI/package metadata.
- Add tests for request-budget progress, early findings, setup stages, monitor failures, and response-body privacy.
- Improve Debian documentation/build validation and make release workflows tag/version aware.


## 2.3.0
- Expand automatic parameter checks to the full built-in candidate list within the fixed request budget.
- Report observed parameter names, candidate inventory size, and completed parameter checks separately.
- Require corroboration from two distinct traversal encodings before emitting an LFI canary finding.
- Treat hostname-shaped responses as medium-confidence evidence and only inspect text responses for that heuristic.
- Clarify automatic discovery coverage and limitations in the report and documentation.
- Set project maintainer metadata to Sp2ceT0ch.
- Add SARIF 2.1.0 export with stable rule IDs and fingerprints for CI/code-scanning workflows.

## 2.2.1
- Clarified that `fuzz` is the reserved marker value while the parameter name is user-selected and arbitrary.
- Replaced image-only wording in CLI help, runtime notes, and examples with generic parameter syntax.
- Added regression coverage for multiple path and query parameter names.
- Synchronized package version metadata.

## 2.2.0
- Added explicit `/name=fuzz` and `?name=fuzz` parameter markers.
- Explicit markers focus scanning on only the selected parameter.
- Added safe path-segment replacement and preservation of unrelated query values.
- Added regression tests and expanded README examples and sample output.
- Updated CLI help and package metadata.

## 2.1.0
- Streamlined the top-level CLI.
- Added same-origin discovery and bounded low-sensitivity LFI canary checks.
- Added JSON and HTML reporting.
- Hardened scope and redirect handling.
