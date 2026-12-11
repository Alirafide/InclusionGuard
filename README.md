# InclusionGuard 1.3.0

A scoped Python toolkit for authorized LFI/RFI verification, PortSwigger Web Security Academy Path Traversal profiles, and bounded CTF challenge testing.

> **Source distribution status:** This GitHub repository currently contains the project landing page. The complete source distribution is provided separately as the ZIP attached by the maintainer; the full source tree has not yet been committed here. Do not clone this repository expecting the scanner modules to be present yet.

## Download the source

Download **InclusionGuard-1.3.0.zip** from the project maintainer's release attachment. It contains the Python package, tests, wordlists, local demo challenge, MIT license, security policy, and GitHub Actions workflow.

## Installation (macOS / Linux)

Python 3.10 or later is required.

```bash
unzip InclusionGuard-1.3.0.zip
cd InclusionGuard-1.3.0
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
python -m inclusionguard --version
python -m unittest discover -s tests -v
```

## Modes

- `academy`: six PortSwigger Web Security Academy Path Traversal lab profiles. Each run targets one active lab instance.
- `ctf`: bounded, same-origin LFI/path-traversal checks for one explicitly authorized CTF host, with OS file-read marker verification and common flag-pattern recognition.
- Default developer mode: verifies suspected LFI/RFI with harmless owner-controlled canary markers.

Example authorized CTF check:

```bash
python -m inclusionguard ctf \
  --url "https://YOUR-CTF-LAB.example/" \
  --authorized \
  --allow-host YOUR-CTF-LAB.example \
  --max-requests 80 \
  --output reports/ctf-report.json
```

Local demo:

```bash
python examples/demo_lab.py
# In another terminal:
python -m inclusionguard ctf --url http://127.0.0.1:8765/ \
  --authorized --allow-host 127.0.0.1 --allow-private-target \
  --endpoint "/download?filename=sample.jpg" --param filename \
  --flag-path /var/www/html/flag.txt
```

## Verification

Version 1.3.0 passed 34 unit/integration tests, including a real loopback HTTP smoke test against the simulated demo application and mocked tests for the six Academy traversal profiles. These are not live tests against every PortSwigger or CTF target.

## Important limitations

No generic scanner can guarantee solving every LFI/RFI challenge on the internet. Challenge implementations vary in routing, authentication, HTTP methods, filters, wrappers, blind behavior, application logic, and flag locations. The current CTF mode is GET-based and does not support all those variants. A negative scan is not proof of security.

Use only targets you own or are explicitly authorized to assess. The CTF runner uses an exact hostname allowlist, one-origin pinning, GET-only requests, redirect blocking, and a bounded request budget. It does not scan the internet for targets, execute included code, run shell commands, or dump arbitrary server files.
