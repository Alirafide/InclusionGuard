# InclusionGuard 2.2.0 — command examples

All commands below are templates. Replace the example host with an application you own or are explicitly authorized to test.

## 1. Mark one path parameter

```bash
inclusionguard --url "https://app.example.test/image=fuzz" --lfi --output reports/image.html
```

Expected behavior:
- Recognizes `image` as a path-style parameter.
- Replaces only the `fuzz` value with built-in low-sensitivity LFI canaries.
- Preserves the route and other query parameters.
- Records the parameter name and evidence summary in the report.

## 2. Mark one query parameter

```bash
inclusionguard --url "https://app.example.test/render?image=fuzz&size=small" --lfi --output reports/render.json
```

Only `image` is fuzzed. `size=small` remains unchanged.

## 3. Fuzz a download filename

```bash
inclusionguard --url "https://app.example.test/download?filename=fuzz" --lfi --output reports/download.html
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
    "Explicit fuzz marker detected for: image. Only these marked parameter(s) are tested.",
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
