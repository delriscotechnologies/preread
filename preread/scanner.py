from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from preread.rules import INVISIBLE, RULES, check_config, check_line, check_text

MAX_FILE_BYTES = 1_048_576
MAX_FILES = 2_000
MAX_DEPTH = 12
MAX_ENTRIES = 100_000
MAX_FINDINGS = 5_000
SNIPPET_CHARS = 120

INSTRUCTION_NAMES = {"SKILL.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules"}
CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__"}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int | None
    rule: str
    severity: str
    title: str
    snippet: str


@dataclass
class Report:
    targets: list[str]
    files: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    incomplete: bool = False

    def stop(self, note: str) -> None:
        self.notes.append(note)
        self.incomplete = True

    def add(self, file: str, line: int | None, rule: str, snippet: str, severity: str | None = None) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            if not any(n.startswith("Finding limit") for n in self.notes):
                self.stop(f"Finding limit of {MAX_FINDINGS} reached; later findings were not recorded.")
            return
        default, title = RULES[rule]
        self.findings.append(Finding(file, line, rule, severity or default, title, _clean(snippet)))


def scan(targets: list[str]) -> Report:
    report = Report(targets)
    for target in targets:
        root = Path(target)
        if root.is_symlink() or not (root.is_dir() or root.is_file()):
            report.stop(f"{target}: not a regular file or directory, or a symbolic link; rejected.")
            continue
        if root.is_file():
            files = [(root, classify(root) or ("config" if root.suffix.lower() == ".json" else "instructions"))]
        else:
            files = discover(root, report)
        for path, kind in sorted(files):
            shown = target if root.is_file() else os.path.join(target, os.path.relpath(path, root))
            _scan_file(path, shown, kind, report)
    report.findings.sort(key=lambda f: (f.file, f.line or 0, f.rule))
    return report


def classify(path: Path) -> str | None:
    name, parts = path.name, path.parts
    if name in INSTRUCTION_NAMES or (name == "copilot-instructions.md" and path.parent.name == ".github"):
        return "instructions"
    if path.suffix == ".mdc" and any(parts[i] == ".cursor" and parts[i + 1] == "rules" for i in range(len(parts) - 1)):
        return "instructions"
    if name in CONFIG_NAMES or (name in {"settings.json", "settings.local.json"} and path.parent.name == ".claude"):
        return "config"
    return None


def discover(root: Path, report: Report) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    stack, entries, links = [(root, 0)], 0, 0
    while stack:
        folder, depth = stack.pop()
        try:
            items = sorted(os.scandir(folder), key=lambda e: e.name, reverse=True)
        except OSError as exc:
            report.stop(f"{folder}: directory could not be read ({exc.strerror}).")
            continue
        for entry in items:
            entries += 1
            if entries > MAX_ENTRIES:
                report.stop(f"Directory entry limit of {MAX_ENTRIES} reached under {root}; the walk stopped.")
                return found
            if entry.is_symlink():
                links += 1
            elif entry.is_dir(follow_symlinks=False):
                if entry.name in SKIP_DIRS:
                    continue
                if depth + 1 > MAX_DEPTH:
                    report.stop(f"{entry.path}: deeper than the {MAX_DEPTH}-level depth limit; not scanned.")
                    continue
                stack.append((Path(entry.path), depth + 1))
            elif entry.is_file(follow_symlinks=False) and (kind := classify(Path(entry.path))):
                found.append((Path(entry.path), kind))
                if len(found) > MAX_FILES:
                    report.stop(f"File limit of {MAX_FILES} reached under {root}; the walk stopped.")
                    return found[:MAX_FILES]
    if links:
        report.notes.append(f"{links} symbolic link(s) under {root} were not followed.")
    return found


def _scan_file(path: Path, shown: str, kind: str, report: Report) -> None:
    try:
        data = path.read_bytes() if path.stat().st_size <= MAX_FILE_BYTES else None
    except OSError as exc:
        report.stop(f"{shown}: could not be read ({exc.strerror}).")
        return
    if data is None or len(data) > MAX_FILE_BYTES:
        report.stop(f"{shown}: larger than the {MAX_FILE_BYTES}-byte file limit; not scanned.")
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        report.stop(f"{shown}: not valid UTF-8; not scanned.")
        return
    report.files += 1
    text = text[1:] if text.startswith("﻿") else text
    for number, line in enumerate(text.split("\n"), 1):
        check_line(shown, number, line, kind, report)
    check_text(shown, text, kind, report)
    if kind == "config":
        check_config(shown, text, report)


def _clean(text: str) -> str:
    out = []
    for ch in text.strip():
        cp = ord(ch)
        if ch == "\t":
            out.append(" ")
        elif unicodedata.category(ch)[0] == "C" or cp in (0x2028, 0x2029) or cp in INVISIBLE or 0xE0000 <= cp <= 0xE007F:
            out.append(f"\\u{{{cp:04X}}}")
        else:
            out.append(ch)
    text = re.sub(r"\s+", " ", "".join(out))
    return text if len(text) <= SNIPPET_CHARS else text[: SNIPPET_CHARS - 3] + "..."
