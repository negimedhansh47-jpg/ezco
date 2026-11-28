"""Install-time gate: stop an AI agent's `pip install fake-pkg` BEFORE it runs.

A malicious package can run code the moment it is installed, so catching it at commit
time is too late. This runs as a pre-shell-command hook (Claude Code, Codex, Gemini CLI)
on every command the agent wants to run, and answers "deny" with the reason for the agent."""

import json
import re
import shlex
import sys
from pathlib import Path

from ezco import packages

# (command words, ecosystem). Longest prefixes first so "uv pip install" wins over "uv".
INSTALLERS = [
    (("python", "-m", "pip", "install"), "pypi"), (("python3", "-m", "pip", "install"), "pypi"),
    (("py", "-m", "pip", "install"), "pypi"), (("uv", "pip", "install"), "pypi"),
    (("pip", "install"), "pypi"), (("pip3", "install"), "pypi"), (("uv", "add"), "pypi"),
    (("poetry", "add"), "pypi"), (("pipx", "install"), "pypi"), (("uvx",), "pypi"), (("pipx", "run"), "pypi"),
    (("npm", "install"), "npm"), (("npm", "i"), "npm"), (("npm", "add"), "npm"),
    (("yarn", "add"), "npm"), (("pnpm", "add"), "npm"), (("pnpm", "install"), "npm"), (("pnpm", "i"), "npm"),
    (("bun", "add"), "npm"), (("bun", "install"), "npm"), (("npx",), "npm"), (("bunx",), "npm"),
    (("pnpm", "dlx"), "npm"), (("yarn", "dlx"), "npm"),
]
RUNNERS = {("uvx",), ("pipx", "run"), ("npx",), ("bunx",), ("pnpm", "dlx"), ("yarn", "dlx")}  # only the first name is a package
FLAGS_WITH_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                    "--extra-index-url", "-t", "--target", "--prefix", "-p", "--package", "--registry", "--python"}


def package_name(spec, ecosystem):
    """'requests>=2' -> 'requests', '@org/x@1.2' -> '@org/x'. None for paths, URLs and files."""
    if "://" in spec or "\\" in spec or spec.startswith((".", "~", "/")) \
            or spec.endswith((".whl", ".tar.gz", ".zip", ".tgz")):
        return None
    if ecosystem == "npm":
        at = spec.find("@", 1)  # skip the @ that starts a scope like @org/name
        name = spec if at == -1 else spec[:at]
        scoped = name.startswith("@") and name.count("/") == 1
        return name if (scoped or "/" not in name) and ":" not in name else None  # user/repo = GitHub, skip
    if "/" in spec:
        return None
    return re.split(r"[=<>!~@\[;]", spec, maxsplit=1)[0] or None


def parse_install(command):
    """Return (name, ecosystem) for every package a shell command would install."""
    found = []
    for part in re.split(r"&&|\|\||[;|\n]", command):
        try:
            words = shlex.split(part)
        except ValueError:
            words = part.split()
        lowered = [Path(w).stem.lower() if i == 0 else w.lower() for i, w in enumerate(words)]
        for prefix, ecosystem in INSTALLERS:
            if tuple(lowered[:len(prefix)]) != prefix:
                continue
            skip_next = False
            for word in words[len(prefix):]:
                if skip_next:
                    skip_next = False
                elif word in FLAGS_WITH_VALUE:
                    skip_next = True
                elif not word.startswith("-"):
                    name = package_name(word, ecosystem)
                    if name:
                        found.append((name, ecosystem))
                    if prefix in RUNNERS:
                        break  # the rest are arguments to the tool, not packages
            break
    return found


# harness -> (project hook file, event before a tool runs, matcher for its shell tool). From each tool's docs
# (docs/research-harnesses.md). No Cursor: its docs don't say whether answering "allow" skips the user's own
# approval prompt, and a gate that auto-approves every command would make Cursor less safe.
HARNESSES = {
    "claude": (Path(".claude") / "settings.json", "PreToolUse", "Bash|PowerShell"),
    "codex": (Path(".codex") / "hooks.json", "PreToolUse", "Bash"),
    "gemini": (Path(".gemini") / "settings.json", "BeforeTool", "run_shell_command"),
}
MARK = "ezco agent-hook"


def agent_hook(stdin=sys.stdin, harness="claude"):
    """Pre-shell-command hook. Answers with JSON on stdout and exit 0, the deny format every supported harness
    documents, so it works whichever shell runs it (exit codes get changed by PowerShell). Never blocks on its own errors."""
    blocks = []
    try:
        event = json.loads(stdin.read().lstrip(chr(0xFEFF)))  # Windows shells may prepend a BOM
        command = event.get("tool_input", {}).get("command", "")
        blocks = [f for f in packages.check_packages(sorted(set(parse_install(command)))) if f["severity"] == "BLOCK"]
    except Exception:
        pass
    if not blocks:
        if harness == "gemini":
            print("{}")  # Gemini parses stdout as JSON; its docs allow with {}
        return 0
    lines = [f"ezco blocked this install: {f['where']}: {f['reason']}" for f in blocks]
    lines.append("Do not install it. Use the real package name (check pypi.org / npmjs.com), "
                 "or ask the user before installing anything unknown.")
    reason = "\n".join(lines)
    print(reason, file=sys.stderr)
    if harness == "gemini":
        print(json.dumps({"decision": "deny", "reason": reason}))
    else:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": reason}}))
    return 0


def hook_command(harness="claude"):
    # Forward slashes work in sh, bash, PowerShell and cmd; quotes only when needed,
    # because PowerShell can't run a quoted path without `&`.
    python = sys.executable.replace("\\", "/")
    python = python if " " not in python else chr(34) + python + chr(34)
    return f"{python} -m ezco agent-hook" + ("" if harness == "claude" else f" --for {harness}")


def ours(group):
    text = json.dumps(group)
    return MARK in text or "commit_warden agent-hook" in text  # old name, before ezco


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}


def uninstall_agent(settings_path=None, harness="claude"):
    """Remove only our entry; everything else in the settings file stays."""
    path, event, _ = HARNESSES[harness]
    settings_path = settings_path or path
    settings = load(settings_path)
    groups = settings.get("hooks", {}).get(event, [])
    if not any(ours(g) for g in groups):
        return
    settings["hooks"][event] = [g for g in groups if not ours(g)]
    if not settings["hooks"][event]:
        del settings["hooks"][event]
        if not settings["hooks"]:
            del settings["hooks"]
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    print(f"ezco: agent gate removed from {settings_path}")


def install_agent(settings_path=None, harness="claude"):
    """Add our pre-shell-command hook to this project's settings for that harness, keeping what is there."""
    path, event, matcher = HARNESSES[harness]
    settings_path = settings_path or path
    settings = load(settings_path)
    groups = settings.setdefault("hooks", {}).setdefault(event, [])
    wanted = {"matcher": matcher, "hooks": [{"type": "command", "command": hook_command(harness)}]}
    if [g for g in groups if ours(g)] == [wanted]:
        print(f"ezco: agent gate already in {settings_path}")
        return
    groups[:] = [g for g in groups if not ours(g)] + [wanted]  # also replaces older installs (Bash-only, exit-code hack)
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    name = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI"}[harness]
    print(f"ezco: agent gate on. {name}'s package installs are now checked first ({settings_path})"
          + ("\n  Codex asks you to review and trust new hooks before they run." if harness == "codex" else ""))
