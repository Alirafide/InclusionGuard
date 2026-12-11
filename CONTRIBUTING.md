# Contributing

1. Open an issue describing the use case and its safety impact.
2. Keep checks non-destructive and canary-based. Do not add payloads that read system files, credentials, metadata endpoints, or execute code.
3. Add unit tests for scope enforcement, URL handling, and marker verification.
4. Run `python -m unittest discover -s tests -v` and `python -m inclusionguard --help` before submitting a pull request.
5. Preserve conservative defaults: exact-origin scope, no redirects, bounded response reads, and rate limiting.


Academy-mode changes must preserve the exact HTTPS `*.web-security-academy.net` host restriction, exact-origin pinning, redirect blocking, GET-only behavior, bounded response reads, and no-response-body reporting. Do not generalize Academy lab payloads into production scanning defaults.

## CTF runner tests

The CTF runner must remain exact-origin scoped, GET-only, redirect-blocked, request-bounded, and response-body-minimizing. Add mocked tests for new discovery patterns or indicators. Do not add code-execution payloads or arbitrary internet target discovery.
