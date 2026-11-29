"""Secrets check: finds API keys, tokens and private keys in text, and says how to revoke each one."""

import base64
import json
import math
import re
from collections import Counter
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
    "npm_token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "pypi_token": r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}",
    "huggingface_token": r"\bhf_[A-Za-z0-9]{34,}\b",
    "gitlab_token": r"\bglpat-[A-Za-z0-9_-]{20,}",
    "slack_webhook": r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}",
    "private_key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----",  # RSA, OPENSSH, ENCRYPTED, PGP ... BLOCK
}
COMPILED = {kind: re.compile(rx) for kind, rx in PATTERNS.items()}

# A name that usually holds a secret. It must END with the keyword, so `db_password`
# matches but `tokenizer` and `author` don't. Written without a leading `[\w-]*?` on purpose:
# that version took 29s on one 20,000-character line (it re-scanned the line from every word).
KEYWORD = r"(password|passwd|pwd|secret|secret[_-]?key|api[_-]?key|access[_-]?key|private[_-]?key|token)s?\b"
# `password = "..."` in any file.
GENERIC = re.compile(r"(?:(?<=[_-])|\b)" + KEYWORD + r"""["']?\s*[:=]\s*["']([^"'\s]{8,})["']""", re.IGNORECASE)
# `API_KEY=abc123` without quotes: only in config files, where code like `token = get()` can't appear.
UNQUOTED = re.compile(r"^\s*(?:export\s+)?[\w-]*?" + KEYWORD + r"\s*[:=]\s*([^\s\"'#]{8,})\s*(?:#.*)?$", re.IGNORECASE)  # `# prod` after it hid it
# .npmrc/.pypirc/.netrc and ~/.aws/credentials hold unquoted secrets too
CONFIG_FILE = re.compile(r"(^|[\\/])(\.env[^\\/]*|\.npmrc|\.pypirc|\.netrc|credentials)$|\.(ya?ml|ini|cfg|conf|properties|toml)$",
                         re.IGNORECASE)
JOIN = re.compile(r"[\"']\s*\+\s*[\"']")  # "ghp_abc" + "def": a key split in two to dodge scanners
BASE64 = re.compile(r"[A-Za-z0-9+/]{28,}={0,2}")
PLACEHOLDER = re.compile(r"(?i)your|example|xxxx|changeme|dummy|placeholder|redacted|fake|test|sample|abc123|123456|\*\*\*|^\$|^<|^\{")

# postgres://user:PASSWORD@host - the most common real leak. Local dev databases are skipped.
# Every part has a length cap: an open-ended `*` here re-scanned whole lines and froze on minified files.
URL_CREDS = re.compile(r"\b[a-z][a-z0-9+.-]{0,20}://[^\s:/@'\"]{1,100}:([^\s/@'\"]{6,200})@([^\s/:'\"?]{1,200})",
                       re.IGNORECASE)
# whole host only: a prefix match let localhost.evil.com count as local. No dot = docker service name.
LOCAL_HOST = re.compile(r"^(localhost|127\.[\d.]+|0\.0\.0\.0|host\.docker\.internal|[^.]+)(?![\w.-])", re.IGNORECASE)
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")

IGNORE_MARK = "ezco:ignore"  # put this in a comment to silence a line on purpose

REVOKE_GUIDE = json.loads((Path(__file__).parent / "data" / "revoke_guide.json").read_text())


def mask(secret):
    """Never print a whole secret: reports end up in terminals, logs and screenshots."""
    return secret[:4] + "*" * 8


def looks_random(value):
    """Real keys are long and random; human placeholders and words are not.
    Shannon entropy: 'aaaaaaaa' = 0, a random 20-char key is ~4."""
    if len(value) < 16 or not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
        return False
    counts = Counter(value)
    entropy = -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())
    return entropy >= 3.5


def finding(severity, where, kind, reason):
    return {"severity": severity, "where": where, "reason": reason, "fix": REVOKE_GUIDE[kind]}


def hidden_forms(line):
    """Yield (text, how) for a key written so the plain patterns miss it: split with + or base64-encoded."""
    joined = JOIN.sub("", line)
    if joined != line:
        yield joined, "split into pieces"
    for blob in BASE64.findall(line):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("ascii")
        except ValueError:  # not base64, or not text once decoded
            continue
        yield decoded, "base64-encoded"


def scan_lines(lines, filename):
    """lines = list of (line_number, text). Returns findings."""
    findings = []
    generic_rules = [GENERIC, UNQUOTED] if CONFIG_FILE.search(filename) else [GENERIC]
    for line_number, line in lines:
        if IGNORE_MARK in line:
            continue
        where = f"{filename}:{line_number}"
        for kind, regex in COMPILED.items():
            for match in regex.finditer(line):
                findings.append(finding("BLOCK", where, kind, f"{REVOKE_GUIDE[kind]['name']} found ({mask(match.group())})"))
        for text, how in hidden_forms(line):
            for kind, regex in COMPILED.items():
                for match in ([] if regex.search(line) else regex.finditer(text)):  # plain form already reported
                    findings.append(finding("BLOCK", where, kind,
                                            f"{REVOKE_GUIDE[kind]['name']} found, {how} ({mask(match.group())})"))
        for match in URL_CREDS.finditer(line):
            password, host = match.group(1), match.group(2)
            if not PLACEHOLDER.search(password) and not LOCAL_HOST.match(host):
                findings.append(finding("BLOCK", where, "url_credentials", f"password inside a connection URL ({mask(password)})"))
        for match in JWT.finditer(line):
            findings.append(finding("WARN", where, "jwt", f"JSON Web Token found ({mask(match.group())})"))
        for rule in generic_rules:
            for match in rule.finditer(line):
                value = match.group(2)
                already_found = any(regex.search(value) for regex in COMPILED.values())
                if not already_found and not PLACEHOLDER.search(value):
                    # long random-looking values are almost certainly real keys: block those
                    severity = "BLOCK" if looks_random(value) else "WARN"
                    findings.append(finding(severity, where, "generic",
                                            f"possible hard-coded {match.group(1).lower()} ({mask(value)})"))
    return findings


def scan_text(text, filename):
    return scan_lines(enumerate(text.splitlines(), start=1), filename)


def redact(text):
    """Replace every secret the rules can see, before text is sent to an LLM.
    shortcut: only hides what the regexes catch; unusual secret formats would still be sent."""
    # base64 blobs that decode to a key go too; keys split with + are not caught here
    text = BASE64.sub(lambda m: "[REDACTED:base64]" if any(
        any(r.search(t) for r in COMPILED.values()) for t, _ in hidden_forms(m.group())) else m.group(), text)
    for kind, regex in COMPILED.items():
        text = regex.sub(f"[REDACTED:{kind}]", text)
    text = JWT.sub("[REDACTED:jwt]", text)
    text = URL_CREDS.sub(lambda m: m.group(0).replace(m.group(1), "[REDACTED]", 1), text)
    for rule in (GENERIC, re.compile(UNQUOTED.pattern, re.IGNORECASE | re.MULTILINE)):
        text = rule.sub(lambda m: m.group(0).replace(m.group(2), "[REDACTED]"), text)
    return text
