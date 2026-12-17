from __future__ import annotations

import argparse
import sys
from pathlib import Path
from .payload_inspector import inspect_payloads
from .history import ScanHistory

from . import __version__
from .autoscan import AutoScanner, LFI_PAYLOADS, PARAMETER_WORDS, ScopeError
from .monitor import ConsoleMonitor
from .wordlists import WORDLISTS, load_wordlist


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inclusionguard",
        description=f"InclusionGuard {__version__} — focused LFI and path-traversal assessment for authorized targets.",
        epilog="Examples: --url https://staging.example/file=fuzz OR --url https://staging.example/view?template=fuzz",
    )
    p.add_argument("--url", help="Target URL; use /<parameter>=fuzz or ?<parameter>=fuzz (any parameter name) to select one explicitly")
    p.add_argument("--payloads", action="store_true", help="List the built-in non-destructive LFI canary payloads and exit")
    p.add_argument("--wordlists", action="store_true", help="List built-in parameter names and exit")
    p.add_argument("--show-wordlist", choices=tuple(WORDLISTS), metavar="NAME",
                   help="Print parameters, safe-endpoints, or lfi-safe-canaries")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--lfi", action="store_true", help="Run bounded LFI/path-traversal canary checks")
    mode.add_argument("--rfi", action="store_true", help="Run passive RFI candidate discovery (no remote URL injection)")
    p.add_argument("--output", default="inclusionguard-report.json", help="Output path; .html and .sarif select those report formats (default: JSON)")
    p.add_argument("--no-live", action="store_true", help="Disable live terminal monitoring (useful for scripts and quiet automation)")
    p.add_argument("--inspect-payloads", action="store_true", help="Inspect built-in canary payload metadata without sending requests")
    p.add_argument("--history", action="store_true", help="List recent local scan history")
    p.add_argument("--pdf-output", help="Also export a PDF report (requires inclusionguard[pdf])")
    p.add_argument("--gui", action="store_true", help="Launch the optional desktop interface")
    p.add_argument("--list-plugins", action="store_true", help="List installed InclusionGuard plugins without loading them")
    p.add_argument("--plugin", action="append", default=[], metavar="NAME",
                   help="Explicitly load a trusted installed plugin (repeat to load multiple plugins)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.gui:
        from .gui import main as gui_main
        gui_main()
        return 0
    if args.list_plugins:
        manager = PluginManager()
        discovered = manager.discover()
        if not discovered:
            print("No installed InclusionGuard plugins found.")
        for item in discovered:
            print(f"{item['name']}  ({item['value']})")
        return 0
    if args.inspect_payloads:
        for item in inspect_payloads():
            print(f"[{item.index}] {item.platform} | {item.encoding} | risk={item.risk} | {item.payload}")
            print(f"    {item.purpose}")
        return 0
    if args.history:
        for item in ScanHistory().list():
            print(f"#{item['id']} {item['status']} {item['mode']} {item['target']} ({item['updated_at']})")
        return 0
    if args.payloads:
        print("Built-in LFI canary payloads (low-sensitivity only):")
        for item in LFI_PAYLOADS:
            print(f"  {item}")
        print("No credential, private-key, config, log-poisoning, or code-execution payloads are included.")
        return 0
    if args.wordlists:
        print(f"Built-in parameter discovery wordlist ({len(PARAMETER_WORDS)} entries):")
        for item in PARAMETER_WORDS:
            print(f"  {item}")
        return 0
    if args.show_wordlist:
        entries = load_wordlist(args.show_wordlist)
        print(f"{args.show_wordlist} ({len(entries)} entries):")
        for item in entries:
            print(f"  {item}")
        return 0
    if not args.url:
        parser.error("--url is required unless --help, --payloads, --inspect-payloads, --history, --gui, --wordlists, or --show-wordlist, or --list-plugins is used")
    mode_name = "rfi" if args.rfi else "lfi"  # Safe default is LFI-only.
    monitor = None
    history = None
    scan_id = None
    scanner = None
    scan_completed = False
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
        if args.plugin:
            loaded = scanner.plugin_manager.load(args.plugin)
            print("[+] Loaded trusted plugins: " + ", ".join(loaded))
        history = ScanHistory()
        scan_id = history.create(AutoScanner._redact_url(args.url), mode_name)
        report = scanner.scan()
        scan_completed = True
        history.finish(scan_id, {"requests_sent": report.requests_sent, "pages_discovered": report.pages_discovered, "parameters_tested": report.parameters_tested, "findings": len(report.findings), "report": str(Path(args.output).resolve())})
        if args.pdf_output:
            from .pdf_reports import write_pdf_report
            try:
                write_pdf_report(report.to_dict(), args.pdf_output)
                print(f"[+] PDF report saved: {Path(args.pdf_output).resolve()}")
            except RuntimeError as pdf_error:
                print(f"[!] PDF export failed: {pdf_error}", file=sys.stderr)
                return 2
        print(report.to_json())
        print(f"\n[+] Report saved: {Path(args.output).resolve()}")
        return 1 if report.findings else 0
    except KeyboardInterrupt:
        if not scan_completed and history is not None and scan_id is not None:
            try:
                history.checkpoint(scan_id, {"phase": "keyboard-interrupted",
                    "requests_sent": getattr(scanner, "requests", 0),
                    "progress": getattr(scanner, "progress", 0)}, status="interrupted")
            except Exception:
                pass
        if monitor is not None:
            monitor.fail("Scan interrupted by user; no further requests will be sent.")
        print("\n[!] Scan interrupted by user. No further requests will be sent.", file=sys.stderr)
        return 130
    except (ValueError, ScopeError, OSError, RuntimeError, ImportError) as exc:
        if not scan_completed and history is not None and scan_id is not None:
            try:
                history.checkpoint(scan_id, {"phase": "interrupted",
                    "requests_sent": getattr(scanner, "requests", 0),
                    "progress": getattr(scanner, "progress", 0)}, status="interrupted")
            except Exception:
                pass
        if monitor is not None:
            monitor.fail(str(exc))
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
