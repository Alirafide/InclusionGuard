# InclusionGuard 2.3.0 — command examples

All commands below are templates. Replace the example host with an application you own or are explicitly authorized to test. The parameter name is arbitrary: use `file`, `filename`, `path`, `page`, `template`, `include`, `src`, `image`, or the actual name accepted by your application. Only the marker value `fuzz` is reserved.

## 1. Mark one path parameter (any name)

```bash
inclusionguard --url "https://app.example.test/filename=fuzz" --lfi --output reports/filename.html
```

Expected behavior:
- Recognizes `filename` as the selected path-style parameter. You may use any parameter name; `image` is not special.
- Replaces only the `fuzz` value with built-in low-sensitivity LFI canaries.
- Preserves the route and other query parameters.
- Records the parameter name and evidence summary in the report.

## 2. Mark one query parameter

```bash
inclusionguard --url "https://app.example.test/render?template=fuzz&size=small" --lfi --output reports/render.json
```

Only `template` is fuzzed. `size=small` remains unchanged.

## 3. Fuzz a download filename

```bash
inclusionguard --url "https://app.example.test/download?file=fuzz" --lfi --output reports/download.html
```

## 4. Let automatic discovery find candidate parameters

```bash
inclusionguard --url "https://app.example.test/" --lfi --output reports/discovery.html
```

Without a marker, InclusionGuard performs a small same-origin crawl and tests observed query / GET-form parameter names plus a short fallback candidate set.

## 5. Passive RFI candidate inventory

```bash
inclusionguard --url "https://app.example.test/view?source=fuzz" --rfi --output reports/rfi.json
```

This mode reports candidate file/URL parameters only. It does not send attacker-controlled remote URLs or perform callback tests.

## 6. Inspect built-in test data

```bash
inclusionguard --payloads
inclusionguard --wordlists
```

## SARIF output

```bash
inclusionguard --url "https://app.example.test/download?file=fuzz" --lfi --output reports/inclusionguard.sarif
```

The `.sarif` extension writes a SARIF 2.1.0 document with stable rule identifiers and result fingerprints for CI/code-scanning integrations. It does not include raw response bodies.

## Understanding coverage

The JSON, HTML, and SARIF reports separate parameters observed during same-origin crawling from the built-in candidate inventory and the parameters actually tested. The automatic mode covers query strings, same-origin links and embedded resource URLs, plus GET-form fields. It does not submit forms, inspect POST/JSON bodies, replay cookies or authorization headers, or execute JavaScript.

## Illustrative no-finding terminal output

```text
{
  "target": "https://app.example.test/image=fuzz",
  "mode": "lfi",
  "pages_discovered": 1,
  "parameters_discovered": 1,
  "requests_sent": 5,
  "findings": [],
  "notes": [
    "Explicit fuzz marker detected for: filename. Only these marked parameter(s) are tested.",
    "No low-sensitivity canary was observed. This does not prove the target is free of LFI/path-traversal vulnerabilities."
  ]
}
[+] Report saved: reports/image.html
```

## Illustrative finding object

```json
{
  "type": "LFI / Path Traversal",
  "severity": "High",
  "confidence": "High",
  "parameter": "image",
  "payload_label": "low-sensitivity canary variant 1",
  "status_code": 200,
  "evidence": "A low-sensitivity OS canary indicator was observed; raw response content is not stored.",
  "remediation": "Canonicalize paths, enforce an allowlisted base directory, reject traversal after decoding, and run with least privilege."
}
```

Examples are illustrative and do not claim that any example host is vulnerable. A negative result is not proof of security. Always validate findings safely with the application owner.
