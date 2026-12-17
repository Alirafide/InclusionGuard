from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .autoscan import AutoScanner, LFI_PAYLOADS, PARAMETER_WORDS, ScopeError
from .control import ScanCancelled
from .history import ScanHistory
from .monitor import ConsoleMonitor
from .payloads import PayloadInspector


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inclusionguard",
        description=f"InclusionGuard {__version__} — authorized, bounded LFI/path-traversal assessment.",
        epilog="Use only against systems you own or have explicit written permission to assess.",
    )
    p.add_argument("--url", help="Authorized target URL; /<parameter>=fuzz or ?<parameter>=fuzz selects one parameter")
    p.add_argument("--payloads", action="store_true", help="List the built-in low-sensitivity canary payloads")
    p.add_argument("--inspect-payloads", action="store_true", help="Show payload index, family, purpose and risk")
    p.add_argument("--wordlists", action="store_true", help="List built-in parameter candidates")
    p.add_argument("--gui", action="store_true", help="Launch the optional Tkinter desktop interface")
    p.add_argument("--history", action="store_true", help="List recent local scan history")
    p.add_argument("--history-id", type=int, help="Show a stored scan report by history ID")
    p.add_argument("--enable-plugins", action="store_true", help="Explicitly load installed InclusionGuard Python plugins")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--lfi", action="store_true", help="Run bounded LFI/path-traversal canary checks")
    mode.add_argument("--rfi", action="store_true", help="Run passive RFI candidate discovery only")
    p.add_argument("--post-json", metavar="FILE", help="Explicit JSON object file for same-origin POST canary checks")
    p.add_argument("--json-key", help="Dot-separated existing scalar JSON key to assess with --post-json")
    p.add_argument("--output", default="inclusionguard-report.json", help="Report path (.json, .html, .sarif or optional .pdf)")
    p.add_argument("--no-live", action="store_true", help="Disable live terminal monitoring")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.gui:
        from .gui import main as gui_main
        gui_main()
        return 0
    if args.history:
        for item in ScanHistory().list():
            print(json.dumps(item, ensure_ascii=False))
        return 0
    if args.history_id is not None:
        item = ScanHistory().get(args.history_id)
        if item is None:
            print("[!] History ID not found.", file=sys.stderr)
            return 2
        print(json.dumps(item, indent=2, ensure_ascii=False))
        return 0
    if args.payloads:
        print("Built-in low-sensitivity LFI canaries:")
        for item in LFI_PAYLOADS:
            print(f"  {item}")
        return 0
    if args.inspect_payloads:
        for item in PayloadInspector.inventory():
            print(f"{item.index}. [{item.risk}] {item.family}: {item.value} — {item.purpose}")
        return 0
    if args.wordlists:
        print("Built-in parameter candidates:")
        for item in PARAMETER_WORDS:
            print(f"  {item}")
        return 0
    if not args.url:
        parser.error("--url is required unless a standalone information option is used")
    if args.post_json and not args.json_key:
        parser.error("--json-key is required with --post-json")
    if args.json_key and not args.post_json:
        parser.error("--post-json is required with --json-key")
    if args.post_json and args.rfi:
        parser.error("JSON POST canary scanning is available only in LFI mode.")
    mode_name = "rfi" if args.rfi else "lfi"
    monitor = None
    try:
        monitor = None if args.no_live else ConsoleMonitor(args.url, mode_name)
        if monitor is not None:
            monitor.start()
        safe_target = AutoScanner._redact_url(args.url)
        try:
            answer = input(f"Confirm you own {safe_target} or have explicit permission to test it? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in {"y", "yes"}:
            if monitor is not None:
                monitor.fail("Authorization not confirmed; scan cancelled.")
            print("[!] Authorization not confirmed; scan cancelled.", file=sys.stderr)
            return 2
        post_document = None
        if args.post_json:
            post_document = json.loads(Path(args.post_json).read_text(encoding="utf-8"))
            if not isinstance(post_document, dict):
                raise ValueError("--post-json must contain a JSON object.")
        manager = None
        if args.enable_plugins:
            from .plugins import PluginManager
            manager = PluginManager()
            manager.discover(enabled=True)
            manager.call_hook("before_scan", {"target": safe_target, "mode": mode_name})
        scanner = AutoScanner(args.url, mode=mode_name, output=args.output, progress_callback=monitor)
        report = scanner.scan(post_json=post_document, json_key=args.json_key)
        if manager is not None:
            manager.call_hook("after_scan", {"target": report.target, "mode": report.mode,
                                             "requests_sent": report.requests_sent,
                                             "findings": len(report.findings)})
        history_id = ScanHistory().add(report)
        print(report.to_json())
        print(f"\n[+] Report saved: {Path(args.output).resolve()} | history ID: {history_id}")
        return 1 if report.findings else 0
    except ScanCancelled as exc:
        if monitor is not None:
            monitor.fail(str(exc))
        print(f"\n[!] {exc}", file=sys.stderr)
        return 130
    except KeyboardInterrupt:
        if monitor is not None:
            monitor.fail("Scan interrupted; no further requests will be sent.")
        print("\n[!] Scan interrupted.", file=sys.stderr)
        return 130
    except (ValueError, ScopeError, OSError, json.JSONDecodeError, RuntimeError) as exc:
        if monitor is not None:
            monitor.fail(str(exc))
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
