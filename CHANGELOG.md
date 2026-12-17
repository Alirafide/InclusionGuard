# Changelog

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
