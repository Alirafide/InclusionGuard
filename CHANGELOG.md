# Changelog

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
