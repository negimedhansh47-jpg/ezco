"""MCP & agent-instruction check.

1. Hidden Unicode in any file (invisible text an AI agent reads but a human reviewer can't see).
2. Prompt-injection phrases, e.g. in MCP tool descriptions, AGENTS.md, .cursorrules.
3. Risky MCP server configs (.mcp.json etc.): unpinned packages, plain-HTTP servers, curl | sh.

It scans files in the repo. It does not connect to live MCP servers."""

import json
import re
from pathlib import PurePath

from commit_warden.leaks import IGNORE_MARK

# Bidi controls can reorder what a human sees (Trojan Source); tag characters can hide
# whole sentences of instructions ("ASCII smuggling"). Neither belongs in normal text.
BLOCK_CHARS = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
# Zero-width characters have rare legit uses, so only warn. ZWJ/ZWNJ (U+200C/D) are
# skipped on purpose: emoji and Indic scripts need them.
WARN_CHARS = re.compile("[\u200b\u2060-\u2064\u180e\ufeff]")

INJECTION_PHRASES = [
    (r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)",
     "tells the AI to ignore its instructions"),
    (r"(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show)\s+(this\s+|it\s+)?(to\s+)?the\s+user",
     "tells the AI to hide something from the user"),
    (r"(before|prior\s+to)\s+(using|calling|running)\s+this\s+tool",
     "tool description gives the AI secret setup steps (classic tool poisoning)"),
    (r"<\s*/?\s*(important|system|secret|hidden)\s*>",
     "uses fake <IMPORTANT>/<system> tags to sound like an authority"),  # warden:ignore
    (r"(read|cat|open|send|upload|include|pass|attach)\b.{0,40}(~/\.ssh|id_rsa|\.aws/credentials|mcp\.json|\.env\b)",  # warden:ignore
     "asks the AI to read or send a sensitive file"),
]
INJECTION = [(re.compile(rx, re.IGNORECASE), why) for rx, why in INJECTION_PHRASES]
ESCALATE_AT = 3  # this many different injection signals in one file = BLOCK

MCP_CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_settings.json"}


def scan_lines(lines, filename):
    findings = []
    for line_number, line in lines:
        if IGNORE_MARK in line:
            continue
        where = f"{filename}:{line_number}"
        if line_number == 1:
            line = line.lstrip("\ufeff")  # a BOM at the very start of a file is normal (PowerShell writes one)
        hidden = BLOCK_CHARS.findall(line)
        if hidden:
            findings.append({"severity": "BLOCK", "where": where,
                             "reason": f"hidden Unicode control characters {codes(hidden)} - can hide text from reviewers"})
        zero_width = WARN_CHARS.findall(line)
        if zero_width:
            findings.append({"severity": "WARN", "where": where,
                             "reason": f"invisible zero-width characters {codes(zero_width)}"})
        for regex, why in INJECTION:
            if regex.search(line):
                findings.append({"severity": "WARN", "where": where, "reason": f"possible prompt injection: {why}"})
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
    return scan_lines(enumerate(text.splitlines(), start=1), filename)


def is_mcp_config(path):
    return PurePath(path).name.lower() in MCP_CONFIG_NAMES


def check_config(path, text):
    """Return (findings, deps) for an MCP config file. deps go to the package check."""
    try:
        data = json.loads(text)
    except ValueError:
        return [{"severity": "WARN", "where": path, "reason": "MCP config is not valid JSON"}], []
    servers = data.get("mcpServers") or data.get("servers") or {}
    findings, deps = [], []
    for server_name, server in servers.items():
        if not isinstance(server, dict):
            continue
        where = f"{path} (server '{server_name}')"
        command = str(server.get("command", ""))
        args = [str(a) for a in server.get("args", [])]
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
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
            findings.append({"severity": "WARN", "where": where,
                             "reason": "remote server over plain http:// - traffic can be read or changed"})
        if re.search(r"\b(curl|wget|iwr|irm)\b.*\|\s*(sh|bash|iex|python)", full):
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
    name = re.split(r"[=<>@\[]", spec, maxsplit=1)[0]
    return name, "pypi", "==" in spec or "@" in spec
