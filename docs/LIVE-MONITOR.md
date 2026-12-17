# Live Scan Monitor

The live monitor is enabled by default for interactive scans. It reports work performed by the scanner itself; it is not a timer or simulated animation.

## What appears on screen

- **Initialization and validation:** URL syntax, DNS resolution, and same-origin/public-target scope checks.
- **Discovery:** each same-origin page visited, accepted parameter names, and discovery request totals.
- **Parameter testing:** the exact parameter under test and its source (explicit marker or automatic discovery).
- **Payload execution:** each low-sensitivity canary value immediately before the scanner sends that probe.
- **HTTP activity:** request number, redacted URL, HTTP status, content type, and response byte count.
- **Analysis:** whether a response differs from its baseline and whether a canary-shaped indicator appears.
- **Completion:** total requests, pages, parameter checks, findings, and report path.

Response bodies are never sent to the monitor. Values shown under `[PAYLOAD]` are the actual built-in canaries sent by the scanner, not a preview of hypothetical probes.

## Progress behavior

The progress bar begins at `0%`. It is monotonic and based on completed discovery and probe work, capped by the remaining global request budget. If the scanner stops early because a corroborated finding makes additional probes unnecessary, it marks the unused checks as skipped. A run that reaches the safety request budget reports completion of its bounded plan, not completion of every possible candidate on the website.

`100%` is reserved for a successfully written report. URL validation errors, DNS/scope errors, interruptions, and report write failures do not produce a successful 100% state.

## Example

```text
╔════════════════════════════════════════════════════════════╗
║                  INCLUSIONGUARD v3.0.0                   ║
║                    LIVE SCAN MONITOR                      ║
╚════════════════════════════════════════════════════════════╝
[PROGRESS] [--------------------]   0%
[STAGE] Validating target URL
[STAGE] Checking DNS resolution and target scope
[STAGE] Target validation and scope checks passed
[STAGE] Starting bounded authorized scan
[STAGE] Discovering same-origin pages, resources, and parameter names
[DISCOVERY] Page 1/12: https://authorized.example/
[HTTP] GET https://authorized.example/ (request #1)
[HTTP] status=200 type=text/html bytes=1842
[DISCOVERY] Accepted same-origin page; parameters: file, size
[STAGE] Running bounded LFI/path-traversal canary checks
[PARAMETER] file | source=query | https://authorized.example/view?file=fuzz
[PAYLOAD 1/4] ../../../../../../../../etc/hostname
[HTTP] status=404 type=text/html bytes=92
[ANALYSIS] Response compared against baseline: no canary indicator
[PROGRESS] [##########----------]  50%
[COMPLETE] Scan finished and report saved.
[PROGRESS] [####################] 100%
```

## Disable live output

```bash
inclusionguard --url 'https://authorized.example/?file=fuzz' --no-live
```

The monitor does not change target scope, request budget, payload inventory, or detection policy. Only same-origin GET activity is displayed, redirects remain blocked, and credential-like URL values are redacted.


## Desktop controls

Run `inclusionguard --gui` to open the Tkinter interface. Pause blocks the next network request, Resume continues the active in-memory scan, and Cancel prevents further requests. The controls do not bypass authorization or scope validation.
