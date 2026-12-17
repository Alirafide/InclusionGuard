# Product scope and engineering roadmap

## Current product scope

InclusionGuard is a focused command-line tool for authorized LFI and path-traversal assessment. It includes:

- Same-origin page and embedded-resource discovery with redirect blocking.
- Query-string, discovered GET-form, and explicit path/query marker parameter handling.
- Built-in candidate parameter inventory and bounded request budgets.
- Low-sensitivity local-file canary checks with repeatable evidence corroboration.
- Passive RFI candidate inventory in automatic mode.
- JSON, HTML, SARIF 2.1.0, and optional PDF reports that do not retain raw response bodies or credential-like URL values.
- Advanced canary detection, evidence correlation, confidence scoring, Payload Inspector, and SQLite scan history.
- Optional Tkinter GUI with cooperative pause/resume/stop, plus opt-in plugin entry points.
- Separate, explicitly authorized JSON POST canary workflow; default crawler remains GET-only.
- Default-on live CLI monitoring with actual probe/HTTP/analysis telemetry and report-write-gated progress.
- Separate PortSwigger Web Security Academy and controlled CTF workflows.

## Known coverage gaps

The default automatic GET crawler does not automatically inspect POST or JSON request bodies, cookies, authorization headers, JavaScript-rendered routes, GraphQL operations, or browser-driven workflows. A separate JSON POST canary command supports one explicitly marked JSON field per run; it does not replay authenticated sessions or crawl APIs. It does not submit forms. Automatic RFI mode is candidate discovery, not active remote-include verification. These limits are stated in the report and user documentation.

## Engineering priorities

1. Add an optional, local-only request profile format for authorized authenticated testing, with secrets excluded from all logs and reports.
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
