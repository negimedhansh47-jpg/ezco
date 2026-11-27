"""Secrets check: finds API keys, tokens and private keys in text, and says how to revoke each one."""

import json
import re
from pathlib import Path

# Key type -> regex. Provider-specific patterns are reliable, so they BLOCK.
PATTERNS = {
    "aws_access_key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github_token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
    "anthropic_key": r"\bsk-ant-[A-Za-z0-9_-]{30,}",
    "openai_key": r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{30,}",
    "google_api_key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "stripe_live_key": r"\b[sr]k_live_[0-9A-Za-z]{24,}\b",
    "slack_token": r"\bxox[abprs]-[0-9A-Za-z-]{10,}",
    "groq_key": r"\bgsk_[A-Za-z0-9]{40,}\b",
    "private_key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
}
COMPILED = {kind: re.compile(rx) for kind, rx in PATTERNS.items()}

# Catches `password = "..."`-style assignments. Less certain, so only a WARN.
GENERIC = re.compile(
    r"""(?i)\b\w*?(password|passwd|secret|api_?key|token|auth)\w*\s*[:=]\s*["']([^"'\s]{8,})["']""")
PLACEHOLDER = re.compile(r"(?i)your|example|xxxx|changeme|dummy|placeholder|^\$\{|^<")

REVOKE_GUIDE = json.loads((Path(__file__).parent / "data" / "revoke_guide.json").read_text())


def mask(secret):
    """Never print a whole secret: reports end up in terminals, logs and screenshots."""
    return secret[:4] + "*" * 8


def scan_text(text, filename):
    findings = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        where = f"{filename}:{line_number}"
        for kind, regex in COMPILED.items():
            for match in regex.finditer(line):
                guide = REVOKE_GUIDE[kind]
                findings.append({"severity": "BLOCK", "where": where,
                                 "reason": f"{guide['name']} found ({mask(match.group())})",
                                 "fix": guide})
        for match in GENERIC.finditer(line):
            value = match.group(2)
            already_found = any(regex.search(value) for regex in COMPILED.values())
            if not already_found and not PLACEHOLDER.search(value):
                findings.append({"severity": "WARN", "where": where,
                                 "reason": f"possible hard-coded {match.group(1).lower()} ({mask(value)})",
                                 "fix": REVOKE_GUIDE["generic"]})
    return findings
