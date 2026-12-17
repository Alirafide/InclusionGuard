# Product scope and engineering roadmap

## Current product scope

InclusionGuard is a focused command-line tool for authorized LFI and path-traversal assessment. It includes:

- Same-origin page discovery with redirect blocking.
- Query-string, discovered GET-form, and explicit path/query marker parameter handling.
- Built-in candidate parameter inventory and bounded request budgets.
- Low-sensitivity local-file canary checks with repeatable evidence corroboration.
- Passive RFI candidate inventory in automatic mode.
- JSON and HTML reports that do not retain raw response bodies.
- Separate PortSwigger Web Security Academy and controlled CTF workflows.

## Known coverage gaps

The compact automatic scanner does not currently inspect POST or JSON request bodies, cookies, authorization headers, JavaScript-rendered routes, GraphQL operations, or browser-driven workflows. It does not submit forms. Automatic RFI mode is candidate discovery, not active remote-include verification. These limits are stated in the report and user documentation.

## Engineering priorities

1. Add an optional, local-only request profile format for authorized authenticated testing, with secrets excluded from all logs and reports.
2. Extend passive discovery for JSON/API and client-side route metadata without submitting state-changing requests.
3. Improve differential response normalization for applications with dynamic content.
4. Add regression fixtures for duplicate parameter keys, encoded path segments, unusual content types, and request-budget exhaustion.
5. Add report export metadata, stable finding identifiers, and SARIF output.
6. Add repeatable local benchmark scenarios and publish measured coverage/false-positive behavior before making performance claims.

## Quality standard

A detection must distinguish observed evidence from a heuristic, preserve the exact authorized origin, stop at the configured request budget, and never store raw response bodies or credentials in reports. No release should claim a vulnerability is verified solely from an HTTP status change.
