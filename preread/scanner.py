from __future__ import annotations

import errno
import os
import re
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from preread.rules import INVISIBLE, RULES, check_config, check_line, check_text, redact_secrets

MAX_FILE_BYTES = 1_048_576
MAX_FILES = 2_000
MAX_DEPTH = 12
MAX_ENTRIES = 100_000
MAX_FINDINGS = 5_000
SNIPPET_CHARS = 120

INSTRUCTION_NAMES = {
    "skill.md", "agents.md", "claude.md", "gemini.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".goosehints",
}
CONFIG_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json"}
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


def _is_reparse(path: str | Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def scan(targets: list[str]) -> Report:
    report = Report(targets)
    for target in targets:
        root = Path(target)
        if _is_reparse(root) or not (root.is_dir() or root.is_file()):
            report.stop(f"{target}: not a regular file or directory, or a symbolic link; rejected.")
            continue
        if root.is_file():
            default_kind = "config" if root.suffix.lower() in {".json", ".jsonc"} else "instructions"
            files = [(root, classify(root) or default_kind)]
        else:
            files = discover(root, report)
        for path, kind in sorted(files):
            shown = target if root.is_file() else os.path.join(target, os.path.relpath(path, root))
            _scan_file(path, shown, kind, report)
    report.findings.sort(key=lambda f: (f.file, f.line or 0, f.rule))
    return report


def classify(path: Path) -> str | None:
    name_lower = path.name.lower()
    parts_lower = tuple(p.lower() for p in path.parts)
    if name_lower in INSTRUCTION_NAMES or (name_lower == "copilot-instructions.md" and path.parent.name.lower() == ".github"):
        return "instructions"
    if name_lower.endswith(".instructions.md") and any(
        parts_lower[i] == ".github" and parts_lower[i + 1] == "instructions" for i in range(len(parts_lower) - 1)
    ):
        return "instructions"
    if path.suffix.lower() in {".mdc", ".md"} and (
        ".clinerules" in parts_lower[:-1]
        or any((parts_lower[i], parts_lower[i + 1]) in {(".cursor", "rules"), (".windsurf", "rules")} for i in range(len(parts_lower) - 1))
    ):
        return "instructions"
    if name_lower in CONFIG_NAMES or (
        name_lower in {"settings.json", "settings.local.json"} and path.parent.name.lower() in {".claude", ".gemini"}
    ):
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
            if entry.is_symlink() or _is_reparse(entry.path):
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


def _read_bounded_bytes(path: Path) -> bytes | None:
    if _is_reparse(path):
        raise OSError(errno.ELOOP, "symbolic link or reparse point rejected")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400):
            raise OSError(errno.EINVAL, "not a regular file")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    return None if len(data) > MAX_FILE_BYTES else data


def _scan_file(path: Path, shown: str, kind: str, report: Report) -> None:
    try:
        data = _read_bounded_bytes(path)
    except OSError as exc:
        report.stop(f"{shown}: could not be read ({exc.strerror}).")
        return
    if data is None:
        report.stop(f"{shown}: larger than the {MAX_FILE_BYTES}-byte file limit; not scanned.")
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        report.stop(f"{shown}: not valid UTF-8; not scanned.")
        return
    report.files += 1
    text = text[1:] if text.startswith("\ufeff") else text
    for number, line in enumerate(text.split("\n"), 1):
        check_line(shown, number, line, kind, report)
    check_text(shown, text, kind, report)
    if kind == "config":
        check_config(shown, text, report)


def _clean(text: str) -> str:
    text = redact_secrets(text)
    out = []
    for ch in text.strip():
        cp = ord(ch)
        if ch == "\t":
            out.append(" ")
        elif unicodedata.category(ch)[0] == "C" or cp in (0x2028, 0x2029) or cp in INVISIBLE:
            out.append(f"\\u{{{cp:04X}}}")
        else:
            out.append(ch)
    text = re.sub(r"\s+", " ", "".join(out))
    return text if len(text) <= SNIPPET_CHARS else text[: SNIPPET_CHARS - 3] + "..."
