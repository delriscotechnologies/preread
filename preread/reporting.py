from __future__ import annotations

import json
from dataclasses import asdict

from preread import __version__
from preread.rules import RULES, SEVERITIES
from preread.scanner import MAX_DEPTH, MAX_ENTRIES, MAX_FILE_BYTES, MAX_FILES, MAX_FINDINGS, SNIPPET_CHARS, Report

LIMITS = {
    "file_bytes": MAX_FILE_BYTES,
    "files_per_target": MAX_FILES,
    "directory_depth": MAX_DEPTH,
    "directory_entries_per_target": MAX_ENTRIES,
    "findings": MAX_FINDINGS,
    "snippet_chars": SNIPPET_CHARS,
}


def render_report(report: Report) -> str:
    return json.dumps({
        "tool": "preread",
        "version": __version__,
        "status": "incomplete" if report.incomplete else "completed",
        "targets": report.targets,
        "files_scanned": report.files,
        "summary": {s: sum(f.severity == s for f in report.findings) for s in SEVERITIES},
        "findings": [asdict(f) for f in report.findings],
        "notes": report.notes,
    }, indent=2, ensure_ascii=True)


def render_rules() -> str:
    return json.dumps({
        "tool": "preread",
        "version": __version__,
        "rules": [{"rule": r, "severity": s, "title": t} for r, (s, t) in RULES.items()],
        "limits": LIMITS,
    }, indent=2, ensure_ascii=True)
