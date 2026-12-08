from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from preread import __version__
from preread.reporting import render_json, render_table
from preread.rules import RULES
from preread.scanner import (
    MAX_DEPTH,
    MAX_ENTRIES,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_FINDINGS,
    SNIPPET_CHARS,
    scan,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="preread", description="Offline scanner for the instruction and config files that AI agents read.")
    parser.add_argument("--version", action="version", version=f"preread {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("scan", help="scan files or directories")
    run.add_argument("paths", nargs="+", metavar="PATH")
    run.add_argument("--format", choices=("table", "json"), default="table")
    run.add_argument("--output", metavar="FILE", help="write the report to FILE instead of stdout")
    sub.add_parser("rules", help="list detection rules and limits")
    return parser


def _print_rules() -> int:
    print(f"{'Rule':<7}{'Severity':<10}Title")
    for rule, (severity, title) in RULES.items():
        print(f"{rule:<7}{severity:<10}{title}")
    print(
        f"\nLimits: {MAX_FILE_BYTES} bytes per file, {MAX_FILES} files per target, "
        f"{MAX_DEPTH} directory levels, {MAX_ENTRIES} directory entries per target, "
        f"{MAX_FINDINGS} findings, {SNIPPET_CHARS} snippet characters."
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        return _print_rules()
    out = Path(args.output) if args.output else None
    if out and (out.is_symlink() or out.is_dir() or not out.parent.is_dir()):
        print(f"preread: --output must name a regular file in an existing directory: {out}", file=sys.stderr)
        return 2
    report = scan(args.paths)
    text = (render_json if args.format == "json" else render_table)(report) + "\n"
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
