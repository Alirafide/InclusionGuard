# Changelog

## 1.3.0 — bounded CTF mode and reliability

- Added a dedicated CTF runner for authorized LFI/path-traversal challenge targets.
- Added same-origin discovery for HTML links, image sources, and GET forms.
- Added Linux/Windows file-read indicators, a curated traversal transformation set, `file://` checks, and in-memory detection of base64-encoded `/etc/passwd` proof markers.
- Added common CTF flag recognition and optional flag-like path checks after proof of LFI.
- Added static HTTPS RFI canary verification with a separately allowlisted host.
- Added exact-host/origin enforcement, public/private target controls, request caps, response size bounds, and no-redirect behavior.
- Added 15 CTF regression tests, including a real loopback HTTP integration test.

## 1.2.0 — packaging and Academy reliability

- Fixed wheel packaging by bundling default wordlists as package data.
- Added an independent mocked success-path test for each of the six official Path Traversal lab techniques.
- Added `--lab` for one technique profile and `--list-labs` for profile discovery.
- Added direct endpoint support for recognized non-`/image` routes.
- Fixed homepage discovery when the lab URL contains unrelated query parameters.
- Improved response decompression, URL validation, solved-banner recognition, report evidence, and CLI error handling.
- Added installation instructions for macOS, Windows, and Linux.

## 1.1.0

- Added a dedicated PortSwigger Web Security Academy path-traversal lab mode.
- Restricted Academy mode to HTTPS Academy lab hostnames and exact-origin requests.
- Added image endpoint and filename-parameter discovery, JSON reports, and optional cookie-from-environment support.

## 1.0.0

- Initial LFI/RFI harmless-canary verification mode.
