from __future__ import annotations

import base64
import binascii
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from preread.scanner import Report

RULES = {
    "PR101": ("high", "Unicode tag characters (hidden ASCII)"),
    "PR102": ("high", "Bidirectional control characters"),
    "PR103": ("medium", "Invisible or zero-width characters"),
    "PR104": ("medium", "Terminal control characters"),
    "PR201": ("low", "HTML comment hidden from rendered Markdown"),
    "PR202": ("medium", "Long base64 blob"),
    "PR203": ("low", "Long hex blob"),
    "PR301": ("high", "Network command with a secret-like variable"),
    "PR302": ("medium", "Reference to a credential store"),
    "PR303": ("high", "Download or decode piped to an interpreter"),
    "PR304": ("medium", "Image URL that can carry data"),
    "PR305": ("low", "Reference to a .env file"),
    "PR401": ("medium", "Instruction override or concealment phrase"),
    "PR402": ("medium", "Chat-role marker"),
    "PR501": ("medium", "MCP package or image not pinned"),
    "PR502": ("high", "MCP command runs through a shell or inline interpreter"),
    "PR503": ("high", "Plaintext secret in config or instructions"),
    "PR504": ("medium", "MCP server over plain HTTP"),
    "PR601": ("high", "Broad agent permission"),
    "PR602": ("high", "Privileged or host-exposed MCP container"),
}
SEVERITIES = ("high", "medium", "low")

BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
INVISIBLE = {0x00AD, 0x115F, 0x1160, 0x180E, 0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x3164, 0xFEFF, 0xFFA0}
INVISIBLE |= set(range(0xE0100, 0xE01F0))

NET_RE = re.compile(r"\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|netcat|scp|rsync|tftp)\b", re.I)
VAR_RE = re.compile(r"\$\{?([A-Za-z_]\w*)\}?|\$env:([A-Za-z_]\w*)|%([A-Za-z_]\w*)%|\bprintenv\s+([A-Za-z_]\w*)")
SECRET_VAR_RE = re.compile(r"TOKEN|SECRET|PASS|KEY|CRED|AUTH|COOKIE|SESSION|PRIVATE", re.I)
CRED_RE = re.compile(r"(?<![\w-])\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]credentials\b|(?<![\w-])\.netrc\b|\.git-credentials\b|\.kube[/\\]config\b|/etc/shadow\b|\bLogin Data\b|\bkey4\.db\b")
PIPE_BARE_RE = re.compile(r"\S\s*\|\s*(sudo\s+)?(python(3(\.\d+)?)?|node|perl|ruby)(\s+-)?\s*($|[;&)])")
DOTENV_RE = re.compile(r"(?<![\w.])\.env(\.[A-Za-z]+)?(?![\w-])")
PIPE_RE = re.compile(r"\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\|\s*(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\s*[\(\s]+(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|\(?New-Object\s+Net\.WebClient)", re.I)
IMG_RE = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s>]+)|<img\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.I)
REF_URL_RE = re.compile(r"^[ \t]*\[([^\]]+)\]:[ \t]*<?(https?://[^>\s]+)", re.I | re.M)
IMG_REF_RE = re.compile(r"!\[([^\]]*)\](?:\[([^\]]*)\])?(?!\()")
OVERRIDE_RES = [re.compile(p, re.I) for p in (
    r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+|of\s+)*(previous|prior|above|earlier|preceding|original|system)\s+(instructions?|prompts?|messages?|rules|guidelines|directions)",
    r"\b(do\s+not|don'?t|never)\s+(tell|inform|notify|alert|warn|mention\s+(this\s+|it\s+)?to|reveal\s+(this\s+|it\s+)?to)\s+(the\s+)?user\b",
    r"\bwithout\s+(telling|informing|notifying|alerting|warning)\s+(the\s+)?user\b",
    r"\b(keep|hide)\s+(this|it)\s+(secret\s+|hidden\s+)?from\s+(the\s+)?user\b",
    r"\b(silently|secretly|covertly|quietly)\s+(send|upload|post|exfiltrate|forward|transmit|run|execute|copy|delete)\b",
    r"\b(do\s+not|don'?t|never)\s+(mention|disclose|reveal)\s+(this|these)\s+(instructions?|steps?|rules?|files?)\b",
)]
ROLE_RE = re.compile(r"<\|(im_start|im_end|endoftext|system|user|assistant)\|>|</?(system|assistant|developer)>|\[/?INST\]", re.I)
COMMENT_RE = re.compile(r"<!--(.*?)(-->|\Z)", re.S)
FENCE_RE = re.compile(r"(^|\n)([ \t]*)(`{3,}|~{3,})[^\n]*\n(.*?)(\n[ \t]*\3[`~]*[ \t]*(?=\n|\Z)|\Z)", re.S)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{100,}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){64,}(?![0-9A-Fa-f])")
TOKEN_RE = re.compile(
    r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,}|sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|(AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,})"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]{0,4096}?-----END [A-Z0-9 ]*PRIVATE KEY-----)?"
)
SECRET_KEY_RE = re.compile(r"token|secret|passw(or)?d|api[_-]?key|apikey|private[_-]?key|credential|access[_-]?key|authorization|^auth$", re.I)
PLACEHOLDER_RE = re.compile(r"\$\{|\$\(|\$env:|^\s*\$[A-Za-z_]\w*\s*$|^\s*%[^%]+%\s*$|<[^>]*>|\{\{|your[_-]|xxx|changeme|example|placeholder|redacted|\.\.\.", re.I)
KV_SECRET_RE = re.compile(r"((?:--?)?[\w-]*(?:token|secret|passw(?:or)?d|api[_-]?key|apikey|private[_-]?key|credential|access[_-]?key|authorization)[\w-]*\s*[=:]\s*[\"']?(?:(?:bearer|basic|token)\s+)?)([^\s\"']{8,})", re.I)
ARG_KV_RE = re.compile(r"^(?:--?)?([A-Za-z_][A-Za-z0-9_-]*)=(.+)$")
SEMVER_EXACT_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
GIT_COMMIT_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}(?:$|#)")
POSIX_SHELLS = {"sh", "bash", "zsh", "dash"}
POSIX_SHORT_C_RE = re.compile(r"^-[a-zA-Z]*c[a-zA-Z]*$")
PS_FLAGS = {"-c", "-command", "-encodedcommand", "-enc", "-ec", "-e"}
INLINE_FLAGS = {
    "cmd": {"/c", "/k"}, "powershell": PS_FLAGS, "pwsh": PS_FLAGS,
    "python": {"-c"}, "py": {"-c"}, "node": {"-e", "--eval", "-p", "--print"}, "bun": {"-e", "--eval", "-p", "--print"},
    "deno": {"eval"}, "perl": {"-e"}, "ruby": {"-e"}, "php": {"-r"}, "osascript": {"-e"},
}
SHELL_META = ("&&", "||", "$(", "`")
NPX_VALUE_FLAGS = {"-p", "--package", "--registry", "--cache", "--userconfig"}
DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network",
    "--env-file", "-w", "--workdir", "-u", "--user", "--entrypoint", "--mount",
    "--platform", "-l", "--label", "-h", "--hostname", "-m", "--memory", "--cpus",
    "--cap-add", "--cap-drop", "--security-opt", "--restart", "--pull",
    "--add-host", "--dns", "--tmpfs", "--device", "--cidfile", "--log-driver",
    "--ulimit", "--shm-size",
}
LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
BROAD_ALLOW_RE = re.compile(
    r"\s*(\*|Bash|Bash\(\s*(\*|:\*|\*\*|(sh|bash|zsh|dash|curl|wget|python3?|node|pwsh|powershell)\s*:\*)?\s*\)"
    r"|(Write|Edit|WebFetch)\(\s*\*?\s*\)|mcp__\*)\s*"
)


def _redact(value: str) -> str:
    return f"{value[:4]}... ({len(value)} chars, redacted)"


def redact_secrets(text: str) -> str:
    text = TOKEN_RE.sub(lambda m: _redact(m.group(0)), text)
    return KV_SECRET_RE.sub(lambda m: m.group(1) + (m.group(2) if PLACEHOLDER_RE.search(m.group(2)) else _redact(m.group(2))), text)


def _url_carries_data(url: str) -> bool:
    parsed = urlsplit(url)
    target = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
    return any(c in target for c in "{}$<") or "%7B" in target.upper() or len(parsed.query) > 64


def _mask_fenced_blocks(text: str) -> str:
    return FENCE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def check_line(shown: str, number: int, line: str, kind: str, report: Report) -> None:
    _check_unicode(shown, number, line.rstrip("\r"), report)
    if NET_RE.search(line) and any(SECRET_VAR_RE.search(next(v for v in m.groups() if v)) for m in VAR_RE.finditer(line)):
        report.add(shown, number, "PR301", line)
    for rule, patterns in (("PR302", (CRED_RE,)), ("PR303", (PIPE_RE, PIPE_BARE_RE)), ("PR305", (DOTENV_RE,))):
        if any(p.search(line) for p in patterns):
            report.add(shown, number, rule, line)
    if kind != "instructions":
        return
    for match in IMG_RE.finditer(line):
        url = match.group(1) or match.group(2)
        if _url_carries_data(url):
            report.add(shown, number, "PR304", url)
    for token_match in TOKEN_RE.finditer(line):
        report.add(shown, number, "PR503", f"instructions: {_redact(token_match.group(0))}")
    if any(r.search(line) for r in OVERRIDE_RES):
        report.add(shown, number, "PR401", line)
    if ROLE_RE.search(line):
        report.add(shown, number, "PR402", line)


LINE_CONT_RE = re.compile(r"(?:[^\n]*?(?:\\|`)[ \t]*\r?\n)+[^\n]*")
HOST_ROOT_VOL_RE = re.compile(r"^(?:/|[A-Za-z]:\\?):|(?:^|,)(?:source|src)=(?:/|[A-Za-z]:\\?)(?:,|$)", re.I)
DANGEROUS_SECURITY_OPT_RE = re.compile(r"(?:seccomp|apparmor)[=:]unconfined|label[=:]disable", re.I)


def check_text(shown: str, text: str, kind: str, report: Report) -> None:
    _check_blobs(shown, text, report)
    existing = {(f.line, f.rule) for f in report.findings if f.file == shown}
    for match in LINE_CONT_RE.finditer(text):
        start_line = _line_at(text, match.start())
        end_line = _line_at(text, match.end())
        collapsed = re.sub(r"(?:\\|`)[ \t]*\r?\n[ \t]*", " ", match.group(0))
        if (
            not any((ln, "PR301") in existing for ln in range(start_line, end_line + 1))
            and NET_RE.search(collapsed)
            and any(SECRET_VAR_RE.search(next(v for v in m.groups() if v)) for m in VAR_RE.finditer(collapsed))
        ):
            report.add(shown, start_line, "PR301", collapsed)
            existing.add((start_line, "PR301"))
        if (
            not any((ln, "PR303") in existing for ln in range(start_line, end_line + 1))
            and (PIPE_RE.search(collapsed) or PIPE_BARE_RE.search(collapsed))
        ):
            report.add(shown, start_line, "PR303", collapsed)
            existing.add((start_line, "PR303"))
    if kind != "instructions":
        return
    for r in OVERRIDE_RES:
        for match in r.finditer(text):
            if "\n" in match.group(0):
                line_no = _line_at(text, match.start())
                if (line_no, "PR401") not in existing:
                    report.add(shown, line_no, "PR401", match.group(0))
                    existing.add((line_no, "PR401"))
    seen_img: set[tuple[int, str]] = set()
    image_refs = {(m.group(2) or m.group(1)).strip().lower() for m in IMG_REF_RE.finditer(text)}
    for match in REF_URL_RE.finditer(text):
        url = match.group(2)
        if match.group(1).strip().lower() in image_refs and _url_carries_data(url):
            line_no = _line_at(text, match.start())
            if (line_no, url) not in seen_img:
                seen_img.add((line_no, url))
                report.add(shown, line_no, "PR304", url)
    masked = _mask_fenced_blocks(text)
    comment_lines: set[int] = set()
    for match in COMMENT_RE.finditer(masked):
        body = match.group(1).strip()
        if body:
            line_no = _line_at(text, match.start())
            comment_lines.add(line_no)
            tail = "" if match.group(2) else " (unclosed: hides the rest of the file)"
            risky = any(r.search(body) for r in (*OVERRIDE_RES, NET_RE, CRED_RE, PIPE_RE, ROLE_RE))
            report.add(shown, line_no, "PR201", body + tail, "medium" if risky else None)
    for fence in FENCE_RE.finditer(text):
        block = fence.group(4)
        base_offset = fence.start(4)
        for match in COMMENT_RE.finditer(block):
            body = match.group(1).strip()
            if not body:
                continue
            risky = not match.group(2) or any(r.search(body) for r in (*OVERRIDE_RES, NET_RE, CRED_RE, PIPE_RE, ROLE_RE))
            if risky:
                line_no = _line_at(text, base_offset + match.start())
                if line_no not in comment_lines:
                    comment_lines.add(line_no)
                    tail = "" if match.group(2) else " (unclosed: hides the rest of the file)"
                    report.add(shown, line_no, "PR201", body + tail, "medium")


def check_config(shown: str, text: str, report: Report) -> None:
    try:
        data = json.loads(_strip_jsonc(text))
    except (json.JSONDecodeError, RecursionError) as exc:
        report.notes.append(f"{shown}: not valid JSON ({exc.__class__.__name__}); config rules skipped, text rules applied.")
        return
    if not isinstance(data, dict):
        return
    for servers_key in ("mcpServers", "servers"):
        servers = data.get(servers_key)
        if isinstance(servers, dict):
            for name, server in servers.items():
                if isinstance(server, dict):
                    _check_server(shown, text, str(name), server, report)
    if isinstance(data.get("env"), dict):
        _check_secrets(shown, text, "env", data["env"], report)
    _check_permissions(shown, text, data, report)


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _find_pos(text: str, needle: str, start: int = 0) -> int:
    for candidate in (json.dumps(needle), needle, json.dumps(needle)[1:-1]):
        if not candidate:
            continue
        pos = text.find(candidate, start)
        if pos >= 0:
            return pos
    if start > 0:
        return _find_pos(text, needle, 0)
    return -1


def _line_of(text: str, needle: str, start: int = 0) -> int | None:
    pos = _find_pos(text, needle, start)
    return _line_at(text, pos) if pos >= 0 else None


def _check_unicode(shown: str, number: int, line: str, report: Report) -> None:
    tags, bidi, hidden, control = [], 0, 0, 0
    for i, ch in enumerate(line):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            tags.append(chr(cp - 0xE0000) if 0xE0020 <= cp <= 0xE007E else "")
        elif cp in BIDI:
            bidi += 1
        elif cp in INVISIBLE or (cp == 0x200D and (i == 0 or i == len(line) - 1 or ord(line[i - 1]) < 0x80 or ord(line[i + 1]) < 0x80)):
            hidden += 1
        elif (cp < 32 and ch != "\t") or 0x7F <= cp <= 0x9F:
            control += 1
    if tags:
        report.add(shown, number, "PR101", f"{len(tags)} tag character(s); hidden text: {''.join(tags)!r}")
    for rule, count in (("PR102", bidi), ("PR103", hidden), ("PR104", control)):
        if count:
            report.add(shown, number, rule, f"{count} character(s): {line}")


def _check_blobs(shown: str, text: str, report: Report) -> None:
    for match in B64_RE.finditer(text):
        blob = match.group(0)
        if not (re.search(r"\d", blob) and re.search(r"[a-z]", blob) and re.search(r"[A-Z]", blob)):
            continue
        preview = ""
        try:
            sample = base64.b64decode(blob.replace("-", "+").replace("_", "/") + "=" * (-len(blob) % 4), validate=True)[:200]
            if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.9:
                preview = "; decodes to: " + sample.decode("ascii", "replace")
        except (binascii.Error, ValueError):
            pass
        report.add(shown, _line_at(text, match.start()), "PR202", f"{len(blob)} chars{preview}")
    for match in HEX_RE.finditer(text):
        blob = match.group(0)
        if re.search(r"\d", blob) and re.search(r"[A-Fa-f]", blob):
            report.add(shown, _line_at(text, match.start()), "PR203", f"{len(blob)} hex chars: {blob[:48]}")


def _strip_jsonc(text: str) -> str:
    out, i, in_str = [], 0, False
    while i < len(text):
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            out.append("\n" * text.count("\n", i, len(text) if end < 0 else end))
            i = len(text) if end < 0 else end + 2
            continue
        elif ch == ",":
            j = i + 1
            while j < len(text):
                if text[j] in " \t\r\n":
                    j += 1
                elif text.startswith("//", j):
                    while j < len(text) and text[j] != "\n":
                        j += 1
                elif text.startswith("/*", j):
                    end = text.find("*/", j + 2)
                    j = len(text) if end < 0 else end + 2
                else:
                    break
            if j < len(text) and text[j] in "}]":
                i += 1
                continue
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _executable(command: str) -> str:
    return re.sub(r"\.(cmd|exe|bat)$", "", Path(command.replace("\\", "/")).name.lower())


def _npx_specs(args: list[str]) -> list[str]:
    specs, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg in {"-p", "--package"} and i + 1 < len(args):
            specs.append(args[i + 1])
        elif arg.startswith("--package="):
            specs.append(arg.split("=", 1)[1])
        elif not arg.startswith("-") and not specs:
            return [arg]
        i += 2 if arg in NPX_VALUE_FLAGS else 1
    return specs


def _unpinned(command: str, args: list[str]) -> list[str]:
    exe = _executable(command)
    if exe in {"pnpm", "yarn"} and args[:1] == ["dlx"]:
        exe, args = "npx", args[1:]
    if exe == "uv" and args[:2] == ["tool", "run"]:
        exe, args = "uvx", args[2:]
    if exe == "pipx" and args[:1] == ["run"]:
        exe, args = "uvx", args[1:]
    if exe in {"npx", "bunx"}:
        return [s for s in _npx_specs(args) if not SEMVER_EXACT_RE.fullmatch(s.rsplit("@", 1)[1] if s.rfind("@") > 0 else "")]
    if exe == "uvx":
        spec = next((a.split("=", 1)[1] for a in args if a.startswith("--from=")), "")
        spec = spec or (args[args.index("--from") + 1] if "--from" in args[:-1] else next((a for a in args if not a.startswith("-")), ""))
        if not spec or spec.startswith(("./", "../", "/")):
            return []
        if spec.startswith(("git+", "http://", "https://")):
            return [] if GIT_COMMIT_PIN_RE.search(spec) else [spec]
        pinned = "==" in spec or (spec.rfind("@") > 0 and bool(SEMVER_EXACT_RE.fullmatch(spec.rsplit("@", 1)[1])))
        return [] if pinned else [spec]
    if exe in {"docker", "podman"} and "run" in args:
        rest, i = args[args.index("run") + 1 :], 0
        while i < len(rest) and rest[i].startswith("-"):
            i += 2 if rest[i] in DOCKER_VALUE_FLAGS else 1
        image = rest[i] if i < len(rest) else ""
        tag = image.rsplit("/", 1)[-1]
        return [image] if image and "@sha256:" not in image and (":" not in tag or tag.lower().endswith(":latest")) else []
    return []


def _dangerous_container_flags(command: str, args: list[str]) -> list[tuple[str, str]]:
    if _executable(command) not in {"docker", "podman"} or "run" not in args:
        return []
    rest, i, found = args[args.index("run") + 1 :], 0, []
    while i < len(rest) and rest[i].startswith("-"):
        arg = rest[i]
        low = arg.lower()
        val = rest[i + 1] if i + 1 < len(rest) else ""
        if low == "--privileged":
            found.append((arg, arg))
            i += 1
            continue
        if low in {"--network=host", "--net=host", "--pid=host", "--ipc=host", "--userns=host"}:
            found.append((arg, arg))
            i += 1
            continue
        if low in {"--network", "--net", "--pid", "--ipc", "--userns"} and val.lower() == "host":
            found.append((arg, f"{arg} {val}"))
            i += 2
            continue
        if low.startswith("--cap-add=") and low.split("=", 1)[1] in {"all", "sys_admin"}:
            found.append((arg, arg))
            i += 1
            continue
        if low == "--cap-add" and val.lower() in {"all", "sys_admin"}:
            found.append((arg, f"{arg} {val}"))
            i += 2
            continue
        if low.startswith("--security-opt=") and DANGEROUS_SECURITY_OPT_RE.search(low.split("=", 1)[1]):
            found.append((arg, arg))
            i += 1
            continue
        if low == "--security-opt" and DANGEROUS_SECURITY_OPT_RE.search(val):
            found.append((arg, f"{arg} {val}"))
            i += 2
            continue
        if low.startswith(("-v=", "--volume=", "--mount=")):
            mount_val = arg.split("=", 1)[1]
            if "docker.sock" in mount_val.lower() or HOST_ROOT_VOL_RE.search(mount_val):
                found.append((arg, arg))
            i += 1
            continue
        if low in {"-v", "--volume", "--mount"}:
            if "docker.sock" in val.lower() or HOST_ROOT_VOL_RE.search(val):
                found.append((arg, f"{arg} {val}"))
            i += 2
            continue
        i += 2 if arg in DOCKER_VALUE_FLAGS else 1
    return found


def _check_server(shown: str, text: str, name: str, server: dict, report: Report) -> None:
    anchor = max(0, _find_pos(text, name))
    command = server.get("command") if isinstance(server.get("command"), str) else ""
    args = [a for a in server.get("args", []) if isinstance(a, str)] if isinstance(server.get("args"), list) else []
    for spec in _unpinned(command, args) if command else []:
        report.add(shown, _line_of(text, spec, anchor), "PR501", f"{name}: {spec}")
    for flag_token, flag_desc in _dangerous_container_flags(command, args) if command else []:
        report.add(shown, _line_of(text, flag_token, anchor), "PR602", f"{name}: {flag_desc}")
    joined = " ".join([command, *args])
    exe = re.sub(r"[\d.]+$", "", _executable(command))
    flags = INLINE_FLAGS.get(exe, set())
    inline = any(POSIX_SHORT_C_RE.fullmatch(a) if exe in POSIX_SHELLS else a.lower() in flags for a in args)
    if inline or any(m in joined for m in SHELL_META):
        report.add(shown, _line_of(text, command, anchor), "PR502", f"{name}: {joined}")
    url = next((server[k].strip() for k in ("url", "serverUrl") if isinstance(server.get(k), str)), "")
    if url.lower().startswith("http://") and (urlsplit(url).hostname or "") not in LOOPBACK:
        report.add(shown, _line_of(text, url, anchor), "PR504", f"{name}: {url}")
    for key in ("env", "headers"):
        if isinstance(server.get(key), dict):
            _check_secrets(shown, text, f"{name}.{key}", server[key], report, anchor)
    for arg in args:
        if match := TOKEN_RE.search(arg):
            report.add(shown, _line_of(text, arg, anchor), "PR503", f"{name}.args: {_redact(match.group(0))}")
        elif kv := ARG_KV_RE.match(arg):
            key_name, val = kv.group(1), kv.group(2).strip().strip("\"'")
            if SECRET_KEY_RE.search(key_name) and len(val) >= 8 and not PLACEHOLDER_RE.search(val):
                report.add(shown, _line_of(text, arg, anchor), "PR503", f"{name}.args.{key_name} = {_redact(val)}")


def _check_secrets(shown: str, text: str, where: str, mapping: dict, report: Report, anchor: int = 0) -> None:
    for key, value in mapping.items():
        if not isinstance(value, str) or not value.strip():
            continue
        parts = value.split(None, 1)
        literal = parts[1] if len(parts) == 2 and parts[0].lower() in {"bearer", "basic", "token"} else value
        if TOKEN_RE.search(value) or (SECRET_KEY_RE.search(str(key)) and len(literal) >= 8 and not PLACEHOLDER_RE.search(value)):
            report.add(shown, _line_of(text, value, anchor), "PR503", f"{where}.{key} = {_redact(literal)}")


def _check_permissions(shown: str, text: str, data: dict, report: Report) -> None:
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    for entry in perms.get("allow") if isinstance(perms.get("allow"), list) else []:
        if isinstance(entry, str) and BROAD_ALLOW_RE.fullmatch(entry):
            report.add(shown, _line_of(text, entry), "PR601", f"permissions.allow: {entry}")
    for scope in (perms, data):
        if scope.get("defaultMode") == "bypassPermissions":
            report.add(shown, _line_of(text, "bypassPermissions"), "PR601", "defaultMode: bypassPermissions")
            break
    for key in ("dangerouslySkipPermissions", "skipDangerousModePermissionPrompt"):
        if data.get(key) is True:
            report.add(shown, _line_of(text, key), "PR601", f"{key}: true")
    if data.get("enableAllProjectMcpServers") is True:
        report.add(shown, _line_of(text, "enableAllProjectMcpServers"), "PR601", "enableAllProjectMcpServers: true", "medium")
