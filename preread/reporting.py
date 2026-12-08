from __future__ import annotations

import json
from dataclasses import asdict

from preread import __version__
from preread.rules import SEVERITY_ORDER
from preread.scanner import Report

BANNER = "PREREAD | AGENT FILE SCANNER\nDel Risco Technologies"


def scan_status(report: Report) -> str:
    return "incomplete" if report.incomplete else "completed"


def render_table(report: Report) -> str:
    counts = {s: sum(f.severity == s for f in report.findings) for s in SEVERITY_ORDER}
    lines = [
        BANNER,
        "",
        f"Target(s): {', '.join(report.targets)} | Files scanned: {report.files} | Findings: {len(report.findings)} "
        f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']}) | Status: {scan_status(report)}",
    ]
    for f in report.findings:
        where = f"{f.file}:{f.line}" if f.line else f.file
        lines += ["", f"{f.severity.upper():<7}{f.rule}  {where}", f"       {f.title}", f"       {f.snippet}"]
    if report.notes:
        lines += ["", "Notes:", *(f"  - {n}" for n in report.notes)]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps({
        "tool": "preread",
        "version": __version__,
        "status": scan_status(report),
        "targets": report.targets,
        "files_scanned": report.files,
        "findings": [asdict(f) for f in report.findings],
        "notes": report.notes,
    }, indent=2, ensure_ascii=True)
