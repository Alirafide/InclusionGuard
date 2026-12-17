# Security Policy

## Supported use

InclusionGuard is intended for systems you own, CTF instances whose rules permit automated testing, and your own active PortSwigger Web Security Academy labs. Do not scan a third-party system without explicit written authorization.

## Safety boundaries

- The compact automatic CLI asks for authorization confirmation before scanning.
- Automatic mode is pinned to one exact scheme, hostname, and port; cross-origin links and redirects are not followed.
- Public target names resolving to private, loopback, link-local, multicast, or reserved addresses are blocked. Localhost is permitted for local test labs.
- Automatic mode uses GET requests only, has a hard request budget, rate limiting, response-size limits, and a short timeout.
- Built-in LFI probes are limited to low-sensitivity OS-identification canaries. No password database, private-key, application-secret, cloud-metadata, log-poisoning, file-write, or code-execution probes are included.
- Automatic RFI mode is passive candidate discovery. It does not inject arbitrary remote URLs or perform callbacks.
- Reports do not store raw response bodies or authorization cookies. Credential-like URL values (tokens, API keys, sessions, passwords, and similar fields) are redacted in reports. HTML report values are escaped before rendering.
- Legacy Academy and CTF modules retain their own explicit scope controls, request caps, redirect blocking, and no-raw-response reporting.
- Do not add broad internet scanning, internal-network pivoting, arbitrary secret-file dumping, credential theft, code execution, or destructive actions.

## Reporting a vulnerability

Open a GitHub security advisory or a private issue with the affected version, a safe reproduction, expected versus actual behavior, and test output with secrets removed. Do not attach live credentials, session cookies, or sensitive response bodies.
