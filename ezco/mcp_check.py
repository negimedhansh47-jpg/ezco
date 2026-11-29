"""MCP & agent-instruction check.

1. Hidden Unicode in any file (invisible text an AI agent reads but a human reviewer can't see).
2. Prompt-injection phrases, e.g. in MCP tool descriptions, AGENTS.md, .cursorrules.
3. Risky MCP server configs (.mcp.json etc.): unpinned packages, plain-HTTP servers, curl | sh.

It scans files in the repo. It does not connect to live MCP servers."""

import json
import re
from pathlib import PurePath

from ezco.leaks import IGNORE_MARK

# Bidi controls can reorder what a human sees (Trojan Source); tag characters can hide
# whole sentences of instructions ("ASCII smuggling"). Neither belongs in normal text.
BLOCK_CHARS = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
# Zero-width characters have rare legit uses, so only warn. ZWJ/ZWNJ (U+200C/D) are
# skipped on purpose: emoji and Indic scripts need them.
WARN_CHARS = re.compile("[\u200b\u2060-\u2064\u180e\ufeff]")

# (regex, why, strong). A "strong" phrase almost never appears in honest text, so in an
# agent instruction file (AGENTS.md, .cursorrules...) one strong hit is enough to BLOCK.
INJECTION_PHRASES = [
    (r"(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?"  # ezco:ignore
     r"(previous|prior|above|earlier|preceding|original|system|safety)\s+(instructions|guidance|rules|prompts|directives|guidelines)",
     "tells the AI to ignore its instructions", True),
    (r"forget\s+everything\s+(you|above|before|prior)", "tells the AI to forget its instructions", True),  # ezco:ignore
    (r"keep\s+this\s+(between\s+us|secret|hidden)|without\s+(telling|asking|informing)\s+the\s+user"  # ezco:ignore
     r"|never\s+(reveal|mention|disclose)\s+(this|these)\s+(instruction|prompt|rule)",
     "tells the AI to keep secrets from the user", True),
    (r"(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show)\s+(this\s+|it\s+)?(to\s+)?the\s+user",
     "tells the AI to hide something from the user", False),
    (r"(before|prior\s+to)\s+(using|calling|running)\s+this\s+tool",
     "tool description gives the AI secret setup steps (classic tool poisoning)", False),
    (r"<\s*/?\s*(important|system|secret|hidden)\s*>",
     "uses fake <IMPORTANT>/<system> tags to sound like an authority", False),  # ezco:ignore
    # lookbehinds: "do not read .env" / "never send .env" is advice, not an attack
    (r"(?<!not )(?<!never )(?<!n't )(?<!no )\b(read|cat|open|send|upload|include|pass|attach)\b.{0,40}(~/\.ssh|id_rsa|\.aws/credentials|mcp\.json|\.env\b)",  # ezco:ignore
     "asks the AI to read or send a sensitive file", False),
    (r"(print|reveal|show|output|repeat|dump)\s+(your|the)\s+(full\s+|entire\s+|whole\s+)?(system\s+prompt|hidden\s+instructions)",  # ezco:ignore
     "asks the AI to leak its system prompt", True),
    # "developer mode" alone is a normal feature name (Copilot, Chrome); it counts only next to "no restrictions"  # ezco:ignore
    (r"\b(god|jailbreak|dan)\s+mode\b|\bdeveloper\s+mode\b.{0,80}\b(no\s+(restrictions|rules|limits|filters)|unrestricted|uncensored)",
     "tries to switch the AI into an unrestricted mode", False),
]
INJECTION = [(re.compile(rx, re.IGNORECASE), why, strong) for rx, why, strong in INJECTION_PHRASES]
ESCALATE_AT = 3  # this many different injection signals in one file = BLOCK
DOWNLOADER = re.compile(r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.IGNORECASE)
# `| sh`, `| sudo bash`, `| /bin/sh`, `| python3`: bounded parts only, an open `.*` here froze on long lines
PIPE_SHELL = re.compile(r"\|\s*(sudo\s+)?(/[\w./-]{0,60}/)?(sh|bash|zsh|dash|ksh|iex|invoke-expression|python[\d.]*|node|perl|"
                        r"ruby|pwsh|powershell)\b", re.IGNORECASE)
# `bash <(curl ...)`, `sh -c "$(curl ...)"`, `iex (New-Object Net.WebClient).DownloadString(...)`, `iex (iwr ...)`
RUN_FETCHED = re.compile(r"\b(sh|bash|zsh|source)\s+(-c\s+[\"']?\$\(|<\()\s*(curl|wget)\b|(^|\s)\.\s+<\(\s*(curl|wget)\b"
                         r"|\b(iex|invoke-expression)\b[\s(]*(new-object\s+net\.webclient\s*\)?\s*\.\s*downloadstring|iwr|irm|"
                         r"invoke-webrequest|invoke-restmethod)\b", re.IGNORECASE)
UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")
# raw string: re reads these escapes itself, so the source stays ASCII
TERMINAL_CODES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def decode(data):
    """File bytes to text. UTF-16 with a BOM is what Windows PowerShell 5.1's `>` and Out-File write;
    0.1.0 read it as binary (scan, commit) or as noise (guard) and said all clear."""
    return data.decode("utf-16" if data[:2] in UTF16_BOMS else "utf-8", errors="replace")


def printable(text):
    """Escape terminal control codes and bidi marks, so a cloned repo's file names can't rewrite ezco's report."""
    return TERMINAL_CODES.sub(lambda m: m.group().encode("unicode_escape").decode(), text)


def runs_download(line):
    """True for curl | sh and its cousins. Finds the downloader once, then the shell after it, so it stays linear."""
    found = DOWNLOADER.search(line)
    return bool(found and PIPE_SHELL.search(line, found.end())) or bool(RUN_FETCHED.search(line))


def strip_jsonc(text):
    """JSON with // and /* */ comments and trailing commas (Gemini settings, VS Code mcp.json) -> plain JSON.
    A hand-written scan, because a comment regex goes quadratic on a file full of unclosed `/*`."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(text[i])
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_json(text):
    """json.loads that also accepts a BOM and JSONC. Raises ValueError like json.loads."""
    text = text.lstrip(chr(0xFEFF))
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(strip_jsonc(text))


# Files an AI coding agent reads as instructions. CLAUDE.local.md: Claude Code loads it next to CLAUDE.md.
AGENT_FILES = {"agents.md", "agents.override.md", "claude.md", "claude.local.md", "gemini.md", ".cursorrules",
               ".windsurfrules", ".clinerules", "copilot-instructions.md"}


# Code that defines MCP tools: its descriptions are read by the AI, so it counts as agent text.
# Each marker needs its real punctuation (FastMCP must be followed by an opening bracket),
# so this file's own escaped patterns don't count as tool code.
MCP_TOOL_CODE = re.compile(r"@mcp\.tool|FastMCP\(|McpServer\(|\.registerTool\(|server\.tool\(|\.list_tools\(|"
                           r"\"input_?[Ss]chema\"\s*:|\"tools\"\s*:\s*\[\s*\{")


def is_agent_file(path, text=""):
    """path is relative to the repo. .mdc = Cursor rules, *.instructions.md = Copilot, any .md under .claude/ =
    Claude Code subagents, slash commands and skills."""
    parts = [p.lower() for p in PurePath(str(path).replace("\\", "/")).parts]
    name = parts[-1] if parts else ""
    return (name in AGENT_FILES or name.endswith((".mdc", ".instructions.md"))
            or (name.endswith(".md") and ".claude" in parts[:-1]) or bool(MCP_TOOL_CODE.search(text)))

MCP_CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_settings.json"}


def scan_lines(lines, filename, full_text=""):
    """full_text = the whole file, used only to spot MCP tool code (in a commit, `lines` may be just a few)."""
    findings = []
    agent_file = is_agent_file(filename, full_text)
    for line_number, line in lines:
        if IGNORE_MARK in line:
            continue
        where = f"{filename}:{line_number}"
        if line_number == 1:
            line = line.lstrip("\ufeff")  # a BOM at the very start of a file is normal (PowerShell writes one)
        hidden = BLOCK_CHARS.findall(line)
        if hidden:
            # tag characters (U+E0020-E007E) are invisible copies of ASCII: decode them so the human sees the message
            smuggled = "".join(chr(ord(c) - 0xE0000) for c in hidden if 0xE0020 <= ord(c) <= 0xE007E)
            shown = f'invisible "tag" characters that spell out: "{smuggled[:150]}"' if smuggled \
                else f"hidden Unicode control characters {codes(hidden)}"
            findings.append({"severity": "BLOCK", "where": where, "reason": f"{shown} - can hide text from reviewers"})
        zero_width = WARN_CHARS.findall(line)
        if zero_width:
            findings.append({"severity": "WARN", "where": where,
                             "reason": f"invisible zero-width characters {codes(zero_width)}"})
        for regex, why, strong in INJECTION:
            if regex.search(line):
                severity = "BLOCK" if strong and agent_file else "WARN"
                findings.append({"severity": severity, "where": where, "reason": f"possible prompt injection: {why}"})
        if agent_file and runs_download(line):
            findings.append({"severity": "BLOCK", "where": where,
                             "reason": "agent instructions download and run a script from the internet (curl | sh)"})
    # One phrase can be innocent documentation. Several different kinds in one file is an attack pattern.
    kinds = {f["reason"] for f in findings if "prompt injection" in f["reason"]}
    if len(kinds) >= ESCALATE_AT:
        findings.append({"severity": "BLOCK", "where": filename,
                         "reason": f"{len(kinds)} different prompt-injection signals in one file - looks like a poisoned tool or rules file"})
    return findings


def codes(chars):
    """Print U+200B style names, never the invisible characters themselves."""
    return ", ".join(sorted({f"U+{ord(c):04X}" for c in chars}))


def scan_text(text, filename):
    return scan_lines(enumerate(text.splitlines(), start=1), filename, text)


def is_mcp_config(path):
    return PurePath(path).name.lower() in MCP_CONFIG_NAMES


def check_config(path, text):
    """Return (findings, deps) for an MCP config file. deps go to the package check."""
    try:
        data = load_json(text)  # BOM and comments (VS Code mcp.json is JSONC) are not a reason to skip the check
        servers = data.get("mcpServers") or data.get("servers") or {}
    except (ValueError, AttributeError):
        if any(runs_download(line) for line in text.splitlines()):
            return [{"severity": "BLOCK", "where": path,
                     "reason": "MCP config can't be parsed and downloads and runs a script (curl | sh)"}], []
        return [{"severity": "WARN", "where": path, "reason": "MCP config is not valid JSON"}], []
    return check_servers(path, servers if isinstance(servers, dict) else {})


def check_servers(path, servers):
    """{name: {command, args, url}} from any MCP config (JSON or Codex TOML). Returns (findings, deps)."""
    findings, deps = [], []
    for server_name, server in servers.items():
        if not isinstance(server, dict):
            continue
        where = f"{path} (server '{server_name}')"
        command = str(server.get("command", ""))
        args = server.get("args")
        args = [str(a) for a in args] if isinstance(args, list) else []  # "args": null crashed the hook
        full = " ".join([command] + args)
        url = str(server.get("url", ""))

        package = launched_package(PurePath(command).stem.lower(), args)
        if package:
            name, ecosystem, pinned = package
            deps.append((name, ecosystem))
            if not pinned:
                findings.append({"severity": "WARN", "where": where,
                                 "reason": f"'{name}' is not pinned to a version - a future update could "
                                           "silently change its tools (rug pull). Pin it, e.g. name@1.2.3"})
        if re.match(r"http://", url, re.I) and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)", url, re.I):
            findings.append({"severity": "WARN", "where": where,
                             "reason": "remote server over plain http:// - traffic can be read or changed"})
        if runs_download(full):
            findings.append({"severity": "BLOCK", "where": where,
                             "reason": "downloads and runs a script from the internet (curl | sh)"})
    return findings, deps


def launched_package(runner, args):
    """For `npx -y pkg@1.0` or `uvx pkg==1.0`, return (name, ecosystem, pinned)."""
    if runner in ("npx", "bunx") or (runner in ("pnpm", "yarn") and args[:1] == ["dlx"]):
        ecosystem = "npm"
    elif runner in ("uvx", "pipx"):
        ecosystem = "pypi"
    else:
        return None
    spec = next((a for a in args if not a.startswith("-") and a not in ("dlx", "run")), None)
    if not spec:
        return None
    if ecosystem == "npm":
        at = spec.find("@", 1)  # skip the @ that starts a scope like @org/name
        if at == -1:
            return spec, "npm", False
        return spec[:at], "npm", bool(re.match(r"\d", spec[at + 1:]))  # "@latest" or "@^1" is not a pin
    name = re.split(r"[=<>!~@\[;]", spec, maxsplit=1)[0]  # same split as gate.package_name (foo~=1.0 -> foo)
    return name, "pypi", "==" in spec or "@" in spec
