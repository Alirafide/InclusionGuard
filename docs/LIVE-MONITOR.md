# Live Scan Monitor

InclusionGuard displays live scan telemetry by default. It shows the current phase, same-origin pages being inspected, discovered parameter names, each low-sensitivity canary payload, HTTP status and response size, response-analysis decisions, findings, request counts, and the final report location.

The progress bar starts at 0% and reaches 100% only after the report has been written successfully. Progress is monotonic. The percentage reflects completed discovery and probe work; it is not a time-based animation.

Example:

```text
[STAGE] Initializing authorized scan
[PROGRESS] [--------------------]   0%
[STAGE] Discovering same-origin pages, resources, and parameter names
[DISCOVERY] Page 1/12: https://authorized.example/
[HTTP] GET https://authorized.example/ (request #1)
[HTTP] status=200 type=text/html bytes=1842
[PROGRESS] [######--------------]  30%
[STAGE] Running bounded LFI/path-traversal canary checks
[PARAMETER] file | source=discovered
[PAYLOAD 1/4] ../../../../../../../../etc/hostname
[HTTP] status=404 type=text/html bytes=92
[ANALYSIS] Response compared against baseline: no canary indicator
[PROGRESS] [##########----------]  50%
[COMPLETE] Scan finished and report saved.
[PROGRESS] [####################] 100%
```

Disable live output for scripts:

```bash
inclusionguard --url 'https://authorized.example/?file=fuzz' --no-live
```

Security and privacy:
- Only same-origin GET requests are monitored.
- Response bodies are never printed to the terminal or included in telemetry.
- Credential-like URL values are redacted in displayed request URLs.
- Payloads shown are the actual built-in low-sensitivity canaries used by the scanner.
- The monitor does not change scan scope, request budgets, or detection behavior.
