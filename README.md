# InclusionGuard 1.3.0

**Scoped LFI/RFI verification, PortSwigger Academy path-traversal profiles, and bounded CTF challenge testing.**

InclusionGuard has three deliberately separate operating modes:

1. **Developer mode** verifies suspected LFI/RFI using a harmless marker file or a static HTTPS canary that you control.
2. **Academy mode** tests the six published PortSwigger Web Security Academy **Path Traversal** labs on one active lab instance. It is restricted to HTTPS `*.web-security-academy.net`, exact-origin GET requests, and known proof markers.
3. **CTF mode** discovers same-origin GET endpoints and file-like parameters, then tests a bounded set of common Linux/Windows LFI and path-traversal variants. It can detect common CTF flag formats in the response and optionally test user-specified flag paths after a file-read primitive is confirmed. It is restricted to one exact target origin and requires an explicit host allowlist.

> **Important limitation:** no generic scanner can guarantee solving every LFI/RFI challenge on the internet. Challenges differ in routing, authentication, request method, encoding, wrappers, filters, server version, and flag location. InclusionGuard automates the supported techniques and reports evidence; it is not an all-vulnerability exploit framework. It does not attack arbitrary websites, crawl the internet for targets, execute included code, or submit challenge answers.

## What changed in 1.3.0

- Added bounded CTF mode for authorized challenge instances, with same-origin endpoint discovery and a curated file-like parameter inventory.
- Added Linux `/etc/passwd` and Windows `win.ini` proof detection with common path-traversal transformations.
- Added optional CTF flag-pattern matching and user-specified `flag*` file paths, only after the file-read primitive is verified.
- Added optional static HTTPS RFI canary testing; the canary must be on a separately allowlisted domain you control.
- Added explicit public-vs-private target checks, per-origin pinning, request caps, GET-only requests, redirect blocking, response-size limits, and cookie-from-environment support.
- Added 15 CTF regression tests, including a real loopback HTTP integration test.

## Earlier 1.2.0 changes

- Fixed wheel packaging: the default developer-mode wordlists are now bundled inside the installed Python package. A normal `pip install .` no longer depends on a source checkout being present.
- Added six independent mocked end-to-end regression tests, one for each official Path Traversal lab technique.
- Added direct image-endpoint support for routes other than `/image`, when the URL includes a recognized filename parameter.
- Fixed discovery when the landing URL includes unrelated query parameters such as `?lab=active`.
- Added `--lab` selection and `--list-labs`.
- Improved URL validation, request metadata, gzip/deflate response handling, solved-banner detection, and readable error messages.
- Kept response bodies out of JSON reports and maintained the exact-origin request boundary.

## Requirements

- Python 3.10 or newer.
- No third-party runtime dependencies.
- Written authorization for any non-Academy website you test.

## Install on macOS

Install Python 3.11 with Homebrew if necessary:

```bash
brew install python@3.11
```

Extract the release ZIP, then run:

```bash
cd InclusionGuard
PYTHON="$(brew --prefix python@3.11)/bin/python3.11"
"$PYTHON" -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

For development from a source checkout, use `python -m pip install -e .` instead.

Verify the installation:

```bash
python -m inclusionguard --help
python -m inclusionguard academy --help
python -m inclusionguard academy --list-labs
python -m inclusionguard ctf --help
python -m inclusionguard --version
python -m unittest discover -s tests -v
```

To reactivate the environment in a new Terminal window:

```bash
cd /path/to/InclusionGuard
source .venv/bin/activate
```

## Install on Windows

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
python -m inclusionguard academy --list-labs
```

## Install on Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
python -m inclusionguard academy --list-labs
```

## PortSwigger Academy mode

### Supported lab profiles

| Key | PortSwigger lab | Technique |
|---|---|---|
| `simple-case` | [File path traversal, simple case](https://portswigger.net/web-security/file-path-traversal/lab-simple) | Relative path traversal |
| `absolute-path-bypass` | [Traversal sequences blocked with absolute path bypass](https://portswigger.net/web-security/file-path-traversal/lab-absolute-path-bypass) | Absolute file path |
| `non-recursive-strip` | [Traversal sequences stripped non-recursively](https://portswigger.net/web-security/file-path-traversal/lab-sequences-stripped-non-recursively) | Nested traversal sequence |
| `superfluous-url-decode` | [Traversal sequences stripped with superfluous URL-decode](https://portswigger.net/web-security/file-path-traversal/lab-superfluous-url-decode) | Double-encoded separators |
| `required-path-prefix` | [Validation of start of path](https://portswigger.net/web-security/file-path-traversal/lab-validate-start-of-path) | Expected prefix plus traversal |
| `null-byte-extension-check` | [Validation of file extension with null byte bypass](https://portswigger.net/web-security/file-path-traversal/lab-validate-file-extension-null-byte-bypass) | Encoded NUL before image extension |

These profiles use the solution values documented on the linked official PortSwigger lab pages. The learning path lists these six Path Traversal exercises: [PortSwigger Path Traversal learning path](https://portswigger.net/web-security/learning-paths/path-traversal).

### 1. Launch a lab

Open one of the six labs in PortSwigger Web Security Academy and click **Access the lab**. Keep the instance active and copy its URL, for example:

```text
https://YOUR-LAB-ID.web-security-academy.net/
```

Do not use the `portswigger.net` learning-page URL. The scanner needs the temporary `web-security-academy.net` instance URL.

### 2. Run automatic mode

```bash
python -m inclusionguard academy \
  --url "https://YOUR-LAB-ID.web-security-academy.net/" \
  --authorized \
  --lab auto \
  --output reports/path-traversal.json
```

`auto` tries the six known Path Traversal techniques in order and stops at the first verified `/etc/passwd` response. That means you can use the same command for any one of the six active lab instances; the correct technique is discovered by testing the supported strategies.

### 3. Run one specific lab profile

For a known lab, select the corresponding key to avoid sending unrelated checks:

```bash
python -m inclusionguard academy \
  --url "https://YOUR-LAB-ID.web-security-academy.net/" \
  --authorized \
  --lab superfluous-url-decode \
  --output reports/lab-4.json
```

List profile names at any time:

```bash
python -m inclusionguard academy --list-labs
```

### 4. If automatic endpoint discovery fails

The scanner looks for an image URL and a filename-like query parameter in the lab landing-page HTML. The Academy labs commonly use `/image?filename=...`.

Inspect the product-image request in the browser developer tools or Burp, then provide the endpoint and parameter explicitly:

```bash
python -m inclusionguard academy \
  --url "https://YOUR-LAB-ID.web-security-academy.net/" \
  --authorized \
  --endpoint /image \
  --param filename \
  --lab auto
```

You can also provide a full same-origin endpoint URL. If the endpoint or parameter differs, use the real values you observed in your own lab request.

### Optional Academy session cookie

Most active lab-instance URLs can be tested without manually supplying a cookie. If your Academy session requires one, set it in an environment variable rather than writing it into command history:

```bash
export INCLUSIONGUARD_ACADEMY_COOKIE='session-cookie-value'
```

Then run the Academy command. The cookie is not written to the report. Do not share reports or terminal logs containing session material.

### How success is determined

- The scanner requires HTTP 200 and a response line matching the Linux `/etc/passwd` root-entry format (`root:...:0:0:`).
- It does **not** save or print the retrieved file contents.
- It then makes one additional GET request to check the landing page for a recognized solved-state marker.
- A verified file-read objective and a recognized Academy solved banner are reported separately.
- A negative result is not proof that the target is safe. Confirm that the lab is active and that the endpoint and parameter are correct.

Exit codes: `0` = file-read objective verified; `1` = no supported technique verified; `2` = configuration, scope, or connectivity error.

## CTF mode: bounded LFI and path-traversal checks

CTF mode is intended for your own CTF/Docker lab or a challenge host whose rules explicitly allow automated testing. It does not search for targets on the internet. You must supply the exact target host and confirm authorization. The runner: 

- Crawls a small number of same-origin HTML links, image sources, and GET forms.
- Uses observed query/form parameters plus a curated list of common file-like parameter names; custom parameter and endpoint wordlists are supported.
- Tests a limited set of Linux and Windows file-read indicators, common traversal transformations, file-URI handling, and PHP base64-filter detection.
- Stops when a strong OS-file marker is confirmed, then optionally checks user-specified `flag*` paths.
- Looks for common `flag{...}`, `CTF{...}`, `HTB{...}`, and related flag patterns.
- Does not save arbitrary response bodies. Only a recognized challenge flag may appear in the JSON report.

### Remote challenge (HTTPS)

```bash
python -m inclusionguard ctf \
  --url "https://YOUR-CTF-LAB.example/" \
  --authorized \
  --allow-host YOUR-CTF-LAB.example \
  --params-file inclusionguard/data/inclusion-parameters.txt \
  --max-requests 80 \
  --delay 0.5 \
  --output reports/ctf-report.json
```

### Specify the endpoint and parameter

When the page does not expose the vulnerable request automatically, inspect the request in browser developer tools or Burp and provide the endpoint and parameter you observed:

```bash
python -m inclusionguard ctf \
  --url "https://YOUR-CTF-LAB.example/" \
  --authorized \
  --allow-host YOUR-CTF-LAB.example \
  --endpoint "/image?filename=7.jpg" \
  --param filename \
  --output reports/ctf-report.json
```

### Check a known CTF flag path after confirming LFI

Custom paths are deliberately restricted to absolute paths whose basename starts with `flag` (for example `/flag`, `/flag.txt`, or `/var/www/html/flag.txt`). The runner does not use this option to request password databases or arbitrary configuration files.

```bash
python -m inclusionguard ctf \
  --url "https://YOUR-CTF-LAB.example/" \
  --authorized \
  --allow-host YOUR-CTF-LAB.example \
  --endpoint "/download?file=sample.txt" \
  --param file \
  --flag-path /var/www/html/flag.txt \
  --output reports/ctf-report.json
```

### Local Docker/VM challenge

Private and loopback targets require an additional explicit switch. This option is intended only for a local lab you control:

```bash
python -m inclusionguard ctf \
  --url "http://127.0.0.1:8080/" \
  --authorized \
  --allow-host 127.0.0.1 \
  --allow-private-target \
  --output reports/local-ctf.json
```

### Optional static RFI canary

To verify remote inclusion without executing server-side code, host a plain-text file with a unique marker over HTTPS on a domain you control:

```bash
python -m inclusionguard ctf \
  --url "https://YOUR-CTF-LAB.example/" \
  --authorized \
  --allow-host YOUR-CTF-LAB.example \
  --rfi-canary-url "https://canary.YOUR-DOMAIN.example/inclusionguard.txt" \
  --rfi-marker "YOUR_UNIQUE_MARKER_123456" \
  --allow-canary-host canary.YOUR-DOMAIN.example
```

This checks only whether the exact static marker appears in the response. It does not use executable PHP/JSP/ASPX canaries or attempt code execution.

### Authenticated CTF instances

An optional cookie may be read from an environment variable. Do not put session cookies directly in command history or commit them to Git:

```bash
export INCLUSIONGUARD_CTF_COOKIE='your-session-cookie'
```

Then run the same `ctf` command. The cookie is not written to the report.

### CTF mode limitations

CTF mode currently supports GET-based routes and file-like query parameters. It does not yet support POST/JSON bodies, multipart forms, blind/time-based inclusion, PHP stream-wrapper exploitation, source-code disclosure chains, log/session poisoning, or application-specific authentication flows. Supply the correct lab endpoint/parameter and challenge flag path when automatic discovery cannot infer them. A negative result is not proof that the application is secure.

## Developer mode: safe LFI/RFI canary verification

Developer mode is not an exploit-payload fuzzer. It checks whether a user-controlled parameter can include a harmless marker you have deliberately placed on a server/domain you administer.

### LFI canary

Create a harmless text file on your own web server, readable by the application process, and place a unique token inside it. Example:

```text
INCLUSIONGUARD_LFI_CANARY_REPLACE_WITH_A_RANDOM_TOKEN
```

Run:

```bash
python -m inclusionguard \
  --url https://staging.example.test/ \
  --authorized \
  --allow-host staging.example.test \
  --mode lfi \
  --lfi-canary-path /var/www/inclusionguard-canary.txt \
  --lfi-marker INCLUSIONGUARD_LFI_CANARY_REPLACE_WITH_A_RANDOM_TOKEN \
  --output reports/lfi.json
```

### RFI canary

Host a plain-text HTTPS canary containing a unique marker on a domain you control:

```bash
python -m inclusionguard \
  --url https://staging.example.test/ \
  --authorized \
  --allow-host staging.example.test \
  --mode rfi \
  --rfi-canary-url https://canary.example.test/inclusionguard.txt \
  --rfi-marker INCLUSIONGUARD_RFI_CANARY_REPLACE_WITH_A_RANDOM_TOKEN \
  --allow-canary-host canary.example.test \
  --output reports/rfi.json
```

## Safety and scope controls

- `--authorized` is mandatory in both modes.
- Developer mode requires an exact starting hostname allowlist and pins requests to the starting origin.
- Academy mode accepts only HTTPS hosts ending in `.web-security-academy.net` and pins requests to the exact lab hostname.
- Redirects are not followed.
- Academy mode sends GET only and makes at most ten requests per run.
- TLS certificate verification remains enabled.
- Academy mode does not launch labs, sign in to PortSwigger, enumerate other Academy users, or access other sites.
- Response bodies are not included in reports.
- Never use the tool against a site without permission.

## Included wordlists

The small bundled files are candidate **parameter names** and low-impact **endpoint names** for developer-mode discovery. They are intentionally not an exploit-payload corpus. For broader discovery, review upstream projects and their licenses:

- [SecLists](https://github.com/danielmiessler/SecLists)
- [Assetnote Wordlists](https://github.com/assetnote/wordlists)
- [PayloadsAllTheThings – File Inclusion](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/File%20Inclusion)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

## Tests

Run the full test suite:

```bash
python -m unittest discover -s tests -v
```

The test suite uses mocked HTTP responses and local validation. It tests each of the six PortSwigger traversal profiles, CTF discovery and marker detection, flag-path constraints, RFI canary validation, request budgets, query-string preservation, and scope restrictions. These tests are not live exploit validation against every challenge.

## License

MIT. Third-party resources linked above retain their own licenses.
