from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .autoscan import AutoScanner, LFI_PAYLOADS, PARAMETER_WORDS, ScopeError
from .monitor import ConsoleMonitor


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inclusionguard",
        description=f"InclusionGuard {__version__} — focused LFI and path-traversal assessment for authorized targets.",
        epilog="Examples: --url https://staging.example/file=fuzz OR --url https://staging.example/view?template=fuzz",
    )
    p.add_argument("--url", help="Target URL; use /<parameter>=fuzz or ?<parameter>=fuzz (any parameter name) to select one explicitly")
    p.add_argument("--payloads", action="store_true", help="List the built-in non-destructive LFI canary payloads and exit")
    p.add_argument("--wordlists", action="store_true", help="List built-in parameter wordlist and exit")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--lfi", action="store_true", help="Run bounded LFI/path-traversal canary checks")
    mode.add_argument("--rfi", action="store_true", help="Run passive RFI candidate discovery (no remote URL injection)")
    p.add_argument("--output", default="inclusionguard-report.json", help="Output path; .html and .sarif select those report formats (default: JSON)")
    p.add_argument("--no-live", action="store_true", help="Disable live terminal monitoring (useful for scripts and quiet automation)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.payloads:
        print("Built-in LFI canary payloads (low-sensitivity only):")
        for item in LFI_PAYLOADS:
            print(f"  {item}")
        print("No credential, private-key, config, log-poisoning, or code-execution payloads are included.")
        return 0
    if args.wordlists:
        print("Built-in parameter discovery wordlist:")
        for item in PARAMETER_WORDS:
            print(f"  {item}")
        return 0
    if not args.url:
        parser.error("--url is required unless --help, --payloads, or --wordlists is used")
    mode_name = "rfi" if args.rfi else "lfi"  # Safe default is LFI-only.
    monitor = None
    try:
        monitor = None if args.no_live else ConsoleMonitor(args.url, mode_name)
        # Show the live monitor immediately, before waiting for the operator's
        # authorization response. No network request is made at this stage.
        if monitor is not None:
            monitor.start()
        try:
            safe_target = AutoScanner._redact_url(args.url)
            answer = input(f"Confirm you own {safe_target} or have explicit permission to test it? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in {"y", "yes"}:
            if monitor is not None:
                monitor.fail("Authorization not confirmed; scan cancelled.")
            print("[!] Authorization not confirmed; scan cancelled.", file=sys.stderr)
            return 2
        scanner = AutoScanner(args.url, mode=mode_name, output=args.output,
                              progress_callback=monitor)
        report = scanner.scan()
        print(report.to_json())
        print(f"\n[+] Report saved: {Path(args.output).resolve()}")
        return 1 if report.findings else 0
    except KeyboardInterrupt:
        if "monitor" in locals() and monitor is not None:
            monitor.fail("Scan interrupted by user; no further requests will be sent.")
        print("\n[!] Scan interrupted by user. No further requests will be sent.", file=sys.stderr)
        return 130
    except (ValueError, ScopeError, OSError) as exc:
        if "monitor" in locals() and monitor is not None:
            monitor.fail(str(exc))
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
