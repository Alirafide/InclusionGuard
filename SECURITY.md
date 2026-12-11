# Security Policy

## Scope

InclusionGuard is intended for systems you own, CTF instances whose rules permit automated testing, and your own active PortSwigger Web Security Academy labs.

## Safety boundaries

- Developer mode uses only owner-configured file markers and static HTTPS canaries.
- Academy mode is restricted to HTTPS `*.web-security-academy.net` instances and one exact hostname per run.
- CTF mode requires `--authorized` and an exact `--allow-host`; remote targets must use HTTPS and resolve to public IP addresses. Private/loopback targets require `--allow-private-target` and are intended only for a local lab.
- CTF and Academy modes send GET requests only, block redirects, cap the request budget, and do not save arbitrary response bodies.
- RFI testing uses only a static text canary on a separately allowlisted HTTPS domain; no executable canary is included.
- Session cookies are read from environment variables and are not written to JSON reports.
- Do not add functionality for broad internet scanning, arbitrary secret-file dumping, internal-network pivoting, code execution, or destructive actions.

## Reporting a vulnerability

Open a GitHub security advisory or a private issue with the affected version, a safe reproduction, expected versus actual behavior, and test output with secrets removed. Do not attach live credentials, session cookies, or sensitive response bodies.
