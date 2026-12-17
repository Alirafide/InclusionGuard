# Contributing

1. Open an issue describing the use case, affected mode, and safety impact.
2. Keep checks scoped, bounded, and non-destructive. Do not add arbitrary secret-file dumping, credential theft, log poisoning, code execution, or broad internet discovery.
3. Add regression tests for URL validation, origin enforcement, request limits, marker verification, and report escaping when relevant.
4. Run the following checks before submitting a pull request:

   ```bash
   python -m compileall -q inclusionguard tests
   python -m pytest -q
   python -m inclusionguard --help
   ```

5. Preserve conservative defaults: exact-origin scope, redirect blocking, bounded response reads, rate limiting, and no raw response-body storage in reports.

The simplified top-level CLI must remain limited to `--url`, `--help`, `--payloads`, `--wordlists`, `--lfi`, `--rfi`, and `--output`. Do not silently add new top-level switches without discussing the UX and safety implications first.

Academy-mode changes must preserve the exact HTTPS `*.web-security-academy.net` host restriction, exact-origin pinning, redirect blocking, GET-only behavior, bounded response reads, and no-response-body reporting.

CTF runner changes must remain exact-origin scoped, request-bounded, redirect-blocked, and response-body-minimizing. Add mocked tests for new discovery patterns or indicators. Do not add code-execution payloads or arbitrary internet target discovery.
