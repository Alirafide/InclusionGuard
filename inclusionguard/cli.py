from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .scanner import InclusionScanner, ScopeError
from .academy import AcademyRunner, AcademyScopeError, TECHNIQUES, run_to_file
from .ctf import CTFLabRunner, CTFScopeError, run_ctf_to_file, DEFAULT_FLAG_RE

DATA_DIR = Path(__file__).resolve().parent / "data"
WORDLISTS = DATA_DIR


def read_words(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(f"Wordlist not found: {path}")
    return [
        line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inclusionguard",
        description="InclusionGuard: authorized LFI/RFI canary verification, PortSwigger Academy profiles, and bounded CTF mode.",
        epilog="Use `inclusionguard academy --help` for PortSwigger profiles or `inclusionguard ctf --help` for scoped CTF checks.",
    )
    p.add_argument("--version", action="version", version="InclusionGuard 1.3.0")
    p.add_argument("--url", required=True, help="Starting URL, e.g. https://staging.example/")
    p.add_argument("--authorized", action="store_true", help="Confirm you own the site or have written permission")
    p.add_argument("--allow-host", action="append", required=True, help="Exact in-scope hostname; repeat as needed")
    p.add_argument("--mode", choices=["lfi", "rfi", "both"], default="both")
    p.add_argument("--lfi-canary-path", help="Absolute path of your harmless marker file on the web server")
    p.add_argument("--lfi-marker", help="Exact unique text stored inside that canary file")
    p.add_argument("--rfi-canary-url", help="HTTPS URL to a resource you control that returns a unique marker")
    p.add_argument("--rfi-marker", help="Exact unique text returned by your controlled HTTPS canary")
    p.add_argument("--allow-canary-host", action="append", default=[], help="Exact hostname for your RFI canary URL")
    p.add_argument("--params-file", type=Path, default=WORDLISTS / "inclusion-parameters.txt")
    p.add_argument("--paths-file", type=Path, default=WORDLISTS / "safe-endpoints.txt")
    p.add_argument("--discover-paths", action="store_true", help="Probe the small safe endpoint list")
    p.add_argument("--max-pages", type=int, default=15)
    p.add_argument("--max-requests", type=int, default=120, help="Hard-capped at 500 requests")
    p.add_argument("--delay", type=float, default=0.4, help="Seconds between requests (default: 0.4)")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--output", type=Path, default=Path("inclusionguard-report.json"))
    return p


def build_academy_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inclusionguard academy",
        description="Run one or all six PortSwigger Web Security Academy path-traversal lab checks.",
        epilog="Restricted to HTTPS *.web-security-academy.net lab instances. Launch your own lab first.",
    )
    p.add_argument("--url", help="Your active PortSwigger lab-instance URL")
    p.add_argument("--list-labs", action="store_true", help="List supported Path Traversal lab profiles and exit")
    p.add_argument("--lab", choices=["auto"] + [item.key for item in TECHNIQUES], default="auto", help="Run all techniques (auto) or one known lab profile")
    p.add_argument("--authorized", action="store_true", help="Confirm this is your own active Academy lab session")
    p.add_argument("--endpoint", help="Optional image endpoint path, e.g. /image, if auto-discovery fails")
    p.add_argument("--param", help="Optional filename parameter name; defaults to auto-discovery or filename")
    p.add_argument("--delay", type=float, default=0.5, help="Seconds between requests (default: 0.5)")
    p.add_argument("--timeout", type=float, default=12.0)
    p.add_argument("--continue-after-success", action="store_true", help="Run all six techniques even after a match")
    p.add_argument("--cookie-env", default="INCLUSIONGUARD_ACADEMY_COOKIE", help="Environment variable holding optional Academy session cookie")
    p.add_argument("--output", type=Path, default=Path("inclusionguard-academy-report.json"))
    return p



def build_ctf_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inclusionguard ctf",
        description="Bounded LFI/path-traversal CTF checks against one explicitly authorized host.",
        epilog="GET-only, one exact origin, no redirects, no shell or server-side code-execution probes.",
    )
    p.add_argument("--url", required=True, help="Exact challenge URL, for example https://lab.example/")
    p.add_argument("--authorized", action="store_true", help="Confirm this is your own challenge or an explicitly authorized target")
    p.add_argument("--allow-host", action="append", required=True, help="Exact target hostname; repeat only for the same target hostname")
    p.add_argument("--endpoint", action="append", default=[], help="Optional same-origin endpoint path; can be repeated")
    p.add_argument("--endpoints-file", type=Path, help="Optional file containing same-origin endpoint paths")
    p.add_argument("--param", action="append", default=[], help="Optional file-like parameter name; can be repeated")
    p.add_argument("--params-file", type=Path, default=WORDLISTS / "inclusion-parameters.txt", help="Parameter wordlist; at most 12 names are tested per run")
    p.add_argument("--flag-path", action="append", default=[], help="Optional absolute CTF flag path, e.g. /var/www/html/flag.txt; can be repeated")
    p.add_argument("--flag-regex", default=None, help="Custom expression for the challenge flag; default recognizes common flag{...} formats")
    p.add_argument("--max-requests", type=int, default=80, help="Request budget, hard-capped at 120")
    p.add_argument("--delay", type=float, default=0.5, help="Seconds between requests; minimum 0.25")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--allow-private-target", action="store_true", help="Allow a private/local target you control (e.g. a local Docker CTF)")
    p.add_argument("--cookie-env", default="INCLUSIONGUARD_CTF_COOKIE", help="Environment variable holding an optional session cookie")
    p.add_argument("--rfi-canary-url", help="Optional HTTPS text canary URL hosted by you; no executable code")
    p.add_argument("--rfi-marker", help="Exact unique marker contained in your RFI canary")
    p.add_argument("--allow-canary-host", action="append", default=[], help="Exact hostname of your canary; required for RFI test")
    p.add_argument("--output", type=Path, default=Path("inclusionguard-ctf-report.json"))
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "ctf":
        import os
        parser = build_ctf_parser()
        args = parser.parse_args(argv[1:])
        if not args.authorized:
            parser.error("--authorized is required. Test only your own CTF instance or an explicitly authorized target.")
        try:
            parameters = args.param or read_words(args.params_file)
            endpoints = list(args.endpoint)
            if args.endpoints_file:
                endpoints.extend(read_words(args.endpoints_file))
            runner = CTFLabRunner(
                target=args.url,
                allowed_hosts=args.allow_host,
                endpoints=endpoints,
                parameters=parameters,
                flag_paths=args.flag_path,
                flag_regex=args.flag_regex or DEFAULT_FLAG_RE,
                max_requests=args.max_requests,
                delay=args.delay,
                timeout=args.timeout,
                allow_private_target=args.allow_private_target,
                cookie=os.environ.get(args.cookie_env),
                rfi_canary_url=args.rfi_canary_url,
                rfi_marker=args.rfi_marker,
                allowed_canary_hosts=args.allow_canary_host,
            )
            report = run_ctf_to_file(runner, args.output)
            print(report.to_json())
            print(f"\n[+] JSON report saved to: {args.output.resolve()}")
            return 0 if (report.file_read_verified or report.rfi_canary_verified or report.flag_found) else 1
        except (ValueError, FileNotFoundError, CTFScopeError, RuntimeError, OSError) as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2

    if argv and argv[0] == "academy":
        import os
        parser = build_academy_parser()
        args = parser.parse_args(argv[1:])
        if args.list_labs:
            for item in TECHNIQUES:
                print(f"{item.key:30} {item.title}\n  {item.rationale}")
            return 0
        if not args.url:
            parser.error("--url is required unless --list-labs is used.")
        if not args.authorized:
            parser.error("--authorized is required. Use only your own active PortSwigger Academy lab instance.")
        try:
            runner = AcademyRunner(
                target=args.url,
                lab=args.lab,
                parameter=args.param,
                endpoint=args.endpoint,
                delay=args.delay,
                timeout=args.timeout,
                stop_on_success=not args.continue_after_success,
                cookie=os.environ.get(args.cookie_env),
            )
            report = run_to_file(runner, args.output)
            print(report.to_json())
            print(f"\n[+] JSON report saved to: {args.output.resolve()}")
            return 0 if report.passwd_disclosure_verified else 1
        except (ValueError, FileNotFoundError, AcademyScopeError, RuntimeError, OSError) as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2

    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("--authorized is required. Test only websites you own or are explicitly allowed to assess.")
    try:
        parameters = read_words(args.params_file)
        paths = read_words(args.paths_file) if args.discover_paths else []
        scanner = InclusionScanner(
            base_url=args.url,
            allowed_hosts=args.allow_host,
            mode=args.mode,
            parameters=parameters,
            lfi_canary_path=args.lfi_canary_path,
            lfi_marker=args.lfi_marker,
            rfi_canary_url=args.rfi_canary_url,
            rfi_marker=args.rfi_marker,
            canary_hosts=args.allow_canary_host,
            discover_paths=args.discover_paths,
            paths=paths,
            max_pages=args.max_pages,
            max_requests=args.max_requests,
            delay=args.delay,
            timeout=args.timeout,
        )
        result = scanner.scan()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result.to_json() + "\n", encoding="utf-8")
        print(result.to_json())
        print(f"\n[+] JSON report saved to: {args.output.resolve()}")
        return 1 if result.findings else 0
    except (ValueError, FileNotFoundError, ScopeError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
