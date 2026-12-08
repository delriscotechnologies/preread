from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from preread import __version__
from preread.reporting import render_report, render_rules
from preread.scanner import scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="preread", description="Offline scanner for the instruction and config files that AI agents read. Output is JSON.")
    parser.add_argument("--version", action="version", version=f"preread {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("scan", help="scan files or directories")
    run.add_argument("paths", nargs="+", metavar="PATH")
    run.add_argument("--output", metavar="FILE", help="write the report to FILE instead of stdout")
    sub.add_parser("rules", help="list detection rules and limits")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        sys.stdout.write(render_rules() + "\n")
        return 0
    out = Path(args.output) if args.output else None
    if out and (out.is_symlink() or out.is_dir() or not out.parent.is_dir()):
        print(f"preread: --output must name a regular file in an existing directory: {out}", file=sys.stderr)
        return 2
    report = scan(args.paths)
    text = render_report(report) + "\n"
    if out:
        try:
            out.write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"preread: could not write --output {out}: {exc.strerror}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(text)
    if report.incomplete:
        print("preread: scan incomplete; a target was rejected or a limit was reached (see notes).", file=sys.stderr)
    return 2 if report.incomplete else 1 if report.findings else 0
