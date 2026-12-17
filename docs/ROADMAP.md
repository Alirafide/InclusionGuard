# Product scope and engineering roadmap

## Current product scope

InclusionGuard is a focused command-line tool for authorized LFI and path-traversal assessment. It includes:

- Same-origin page and embedded-resource discovery with redirect blocking.
- Query-string, discovered GET-form, and explicit path/query marker parameter handling.
- Built-in candidate parameter inventory and bounded request budgets.
- Low-sensitivity local-file canary checks with repeatable evidence corroboration.
- Passive RFI candidate inventory in automatic mode.
- JSON, HTML, and SARIF 2.1.0 reports that do not retain raw response bodies or credential-like URL values.
- Default-on live CLI monitoring with actual probe/HTTP/analysis telemetry and report-write-gated progress.
- Separate PortSwigger Web Security Academy and controlled CTF workflows.

## Known coverage gaps

The automatic crawler does not submit forms or inspect cookies, authorization headers, JavaScript-rendered routes, GraphQL operations, or browser-driven workflows. Explicit JSON POST checks are supported only when the operator supplies a JSON object and selects an existing scalar key. Automatic RFI mode is candidate discovery, not active remote-include verification. These limits are stated in the report and user documentation.

## Engineering priorities

1. Add optional authenticated request profiles with encrypted local secret storage for authorized authenticated testing, with secrets excluded from all logs and reports.
2. Extend passive discovery for JSON/API and client-side route metadata without submitting state-changing requests.
3. Improve differential response normalization for applications with dynamic content.
4. Add regression fixtures for duplicate parameter keys, encoded path segments, unusual content types, and request-budget exhaustion.
5. Expand SARIF interoperability tests, maintain stable finding identifiers, and add richer issue-tracker mappings.
6. Add repeatable local benchmark scenarios and publish measured coverage/false-positive behavior before making performance claims.

## Quality standard

A detection must distinguish observed evidence from a heuristic, preserve the exact authorized origin, stop at the configured request budget, and never store raw response bodies or credentials in reports. No release should claim a vulnerability is verified solely from an HTTP status change.


## Competitive position

InclusionGuard is deliberately a **specialist LFI/path-traversal assessor**, not a general-purpose web fuzzer or full web application scanner.

- [ffuf](https://github.com/ffuf/ffuf) provides broad web fuzzing, including parameter and POST-data fuzzing, and exposes concurrency, rate, and delay controls. InclusionGuard currently has a narrower built-in LFI candidate workflow and a fixed global request budget.
- [Nuclei](https://github.com/projectdiscovery/nuclei) is built around a large, extensible template ecosystem and workflow execution. InclusionGuard currently ships a focused, code-defined set of checks rather than a user-authored template engine.
- [Burp Suite Professional](https://portswigger.net/burp/pro.html) combines application crawling, automated auditing, manual testing controls, and reporting. InclusionGuard currently does not provide browser-driven crawling, JavaScript analysis, authenticated request replay, or broad vulnerability auditing.
- The [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) treats input-vector enumeration and vulnerability testing as separate activities. InclusionGuard covers only a bounded subset of those vectors in its automatic mode.

The engineering goal is to be dependable and useful in its narrow specialty before expanding breadth. Feature coverage, request safety, evidence quality, and measured false-positive behavior take priority over marketing claims that it is faster or more comprehensive than these projects.


## Delivered in 3.0.0

- Tkinter desktop interface with live event stream and in-session pause/resume/cancel.
- JSON POST canary checks constrained to the validated same-origin endpoint and operator-selected scalar JSON key.
- Evidence fingerprints, two-variant correlation, and numeric confidence scores.
- Payload Inspector, local SQLite history, optional PDF output, and opt-in plugin entry points.

Crash-safe resume, authenticated session replay, browser automation, JavaScript execution, and arbitrary plugin sandboxing are not claimed by this release.
