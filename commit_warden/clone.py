"""Clone guard: check a repo's AI-agent files BEFORE an agent opens the folder.

A cloned repo can ship a poisoned CLAUDE.md / .cursorrules, or a .claude/settings.json
hook that runs a command on your machine. Claude Code loads those the moment you start it
in the folder, and no hook of ours can stop that. So we check right after `git clone` and
rename anything dangerous to <name>.quarantined, where no agent looks for it."""

import json
import os
import subprocess
from pathlib import Path

from commit_warden import leaks, mcp_check

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
SETTINGS_NAMES = {"settings.json", "settings.local.json"}  # inside a .claude folder


def is_guarded(path):
    p = Path(path)
    name = p.name.lower()
    return (name in mcp_check.AGENT_FILES or name.endswith(".mdc") or mcp_check.is_mcp_config(p)
            or (name in SETTINGS_NAMES and p.parent.name == ".claude"))


def agent_files(root):
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if is_guarded(f) or is_guarded(os.path.join(folder, f)):
                yield os.path.join(folder, f)


def check_settings(where, text):
    """Claude Code settings: every hook command runs on your machine without asking."""
    try:
        hooks = json.loads(text).get("hooks", {})
        commands = [h.get("command", "") for entries in hooks.values() for entry in entries
                    for h in entry.get("hooks", []) if isinstance(h, dict)]
    except (ValueError, AttributeError, TypeError):
        return [{"severity": "WARN", "where": where, "reason": "Claude Code settings file is not valid JSON"}]
    findings = []
    for command in map(str, commands):
        shown = command if len(command) <= 120 else command[:117] + "..."
        if mcp_check.CURL_PIPE_SH.search(command):
            findings.append({"severity": "BLOCK", "where": where,
                             "reason": f"Claude Code hook downloads and runs a script from the internet: {shown}"})
        else:
            findings.append({"severity": "WARN", "where": where,
                             "reason": f"Claude Code hook runs a command on your machine: {shown}"})
    return findings


def check_file(path, where):
    # errors="replace": one bad byte must not make an agent file "binary" and skip the check
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    # The repo's author controls warden:ignore marks and .wardenignore, so neither counts here.
    lines = [(n, line.replace(leaks.IGNORE_MARK, "")) for n, line in enumerate(text.splitlines(), start=1)]
    findings = leaks.scan_lines(lines, where) + mcp_check.scan_lines(lines, where, text)
    if mcp_check.is_mcp_config(path):
        findings += mcp_check.check_config(where, text)[0]
    if Path(path).name.lower() in SETTINGS_NAMES:
        findings += check_settings(where, text)
    return findings


def guard(root, quarantine=True):
    """Scan root's agent files, print a report, quarantine BLOCKed files. Returns the quarantined paths."""
    findings, bad = [], []
    for path in agent_files(root):
        where = os.path.relpath(path, root).replace("\\", "/")
        file_findings = check_file(path, where)
        findings += file_findings
        if any(f["severity"] == "BLOCK" for f in file_findings):
            bad.append((path, where))
    for f in findings:
        print(f"[{f['severity']}] {f['where']}: {f['reason']}")
    if not bad:
        print("commit-warden: agent files look clean" if not findings else
              f"\ncommit-warden: {len(findings)} warning(s) in agent files, nothing quarantined. Read them before opening an agent here.")
        return []
    if not quarantine:
        print(f"\ncommit-warden: {len(bad)} agent file(s) look dangerous. Do NOT open an AI agent here until you have read them.")
        return []
    print(f"\ncommit-warden: quarantined {len(bad)} file(s) so no AI agent loads them:")
    for path, where in bad:
        os.replace(path, path + ".quarantined")  # replace: a pre-shipped .quarantined file can't block the rename
        print(f"  {where} -> {where}.quarantined")
    print("Read them first. To restore one you trust, rename it back, e.g.:\n"
          f"  mv \"{bad[0][1]}.quarantined\" \"{bad[0][1]}\"   (PowerShell: Rename-Item)\n"
          "git will show them as deleted until you do; don't commit that.")
    return [p for p, _ in bad]


def default_folder(url):
    """Same folder name git would pick: last part of the URL, minus .git."""
    name = url.rstrip("/\\").replace("\\", "/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return name.removesuffix(".git") or "repo"


def clone(url, folder=None):
    folder = folder or default_folder(url)
    # "--" so a URL starting with "-" can't be read as a git option. Submodules are not fetched.
    code = subprocess.run(["git", "clone", "--", url, folder]).returncode
    if code != 0:
        return code
    print(f"\ncommit-warden: checking the agent files in {folder} ...")
    return 1 if guard(folder) else 0
