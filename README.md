# InclusionGuard 1.3.0

Scoped LFI/RFI verification, PortSwigger Academy Path Traversal profiles, and bounded CTF challenge testing.

## Download

- [Source archive (tar.gz)](https://github.com/Alirafide/InclusionGuard/raw/main/InclusionGuard-1.3.0.tar.gz)
- [Browse the repository](https://github.com/Alirafide/InclusionGuard)

## Install (macOS / Linux)

Python 3.10+ is required.

```bash
tar -xzf InclusionGuard-1.3.0.tar.gz
cd InclusionGuard-1.3.0
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
python -m inclusionguard --version
python -m unittest discover -s tests -v
```

## Modes

- `academy`: six PortSwigger Web Security Academy Path Traversal lab profiles; use an active lab instance you control.
- `ctf`: bounded LFI/path-traversal checks for one explicitly authorized CTF host, including file-read proof and common flag-pattern detection.
- Default developer mode: verifies LFI/RFI with harmless owner-controlled canary markers.

Example CTF run:

```bash
python -m inclusionguard ctf \
  --url "https://YOUR-CTF-LAB.example/" \
  --authorized \
  --allow-host YOUR-CTF-LAB.example \
  --max-requests 80 \
  --output reports/ctf-report.json
```

Local simulated CTF:

```bash
python examples/demo_lab.py
# In a second terminal:
python -m inclusionguard ctf --url http://127.0.0.1:8765/ \
  --authorized --allow-host 127.0.0.1 --allow-private-target \
  --endpoint "/download?filename=sample.jpg" --param filename \
  --flag-path /var/www/html/flag.txt
```

## Verification

Release 1.3.0 passed 34 unit/integration tests, including an actual loopback HTTP smoke test and isolated mock tests for the six Academy traversal profiles. The built wheel was installed in a clean virtual environment and the CLI plus packaged wordlists were verified.

## Limitations

No generic tool can guarantee solving every LFI/RFI challenge. Applications differ in routes, authentication, HTTP methods, filters, wrappers, file locations, and challenge logic. This release does not crawl the internet for targets, execute included code, run shell commands, dump arbitrary secrets, or submit challenge answers. A negative scan is not proof of security.

## Scope and safety

Use only systems you own or are explicitly authorized to test. CTF mode requires an exact hostname allowlist, pins requests to one origin, uses GET requests only, blocks redirects, and applies a bounded request budget. RFI verification uses a static HTTPS text canary hosted by you.

See `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and the full README inside the source archive.
