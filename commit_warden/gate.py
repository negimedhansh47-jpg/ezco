"""Install-time gate: stop an AI agent's `pip install fake-pkg` BEFORE it runs.

A malicious package can run code the moment it is installed, so catching it at commit
time is too late. This runs as a Claude Code PreToolUse hook on every shell command the
agent wants to run. Exit code 2 = Claude Code cancels the command and shows the agent why."""

import json
import re
import shlex
import sys
from pathlib import Path

from commit_warden import packages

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


def agent_hook(stdin=sys.stdin):
    """Claude Code PreToolUse hook. Never blocks on its own errors."""
    try:
        event = json.loads(stdin.read().lstrip(chr(0xFEFF)))  # Windows shells may prepend a BOM
        command = event.get("tool_input", {}).get("command", "")
        findings = packages.check_packages(sorted(set(parse_install(command))))
    except Exception:
        return 0
    blocks = [f for f in findings if f["severity"] == "BLOCK"]
    if not blocks:
        return 0
    lines = [f"commit-warden blocked this install: {f['where']}: {f['reason']}" for f in blocks]
    lines.append("Do not install it. Use the real package name (check pypi.org / npmjs.com), "
                 "or ask the user before installing anything unknown.")
    print("\n".join(lines), file=sys.stderr)
    return 2  # Claude Code: cancel the tool call and show stderr to the agent


MATCHER = "Bash|PowerShell"  # Claude Code on Windows can run shell commands through its PowerShell tool


def hook_command():
    # Claude Code runs hooks in Git Bash, or PowerShell without it. Forward slashes work in both;
    # quotes only when needed, because PowerShell can't run a quoted path without `&`.
    # `exit $LASTEXITCODE`: PowerShell -Command turns exit 2 into 1, which Claude Code would NOT treat as a
    # block. In bash the variable is empty, so plain `exit` keeps the hook's own exit code.
    python = sys.executable.replace("\\", "/")
    return f'{python if " " not in python else chr(34) + python + chr(34)} -m commit_warden agent-hook; exit $LASTEXITCODE'


def uninstall_agent(settings_path=Path(".claude") / "settings.json"):
    """Remove only our PreToolUse entry; everything else in the settings file stays."""
    if not settings_path.exists():
        return
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    pre = settings.get("hooks", {}).get("PreToolUse", [])
    kept = [e for e in pre if not any("commit_warden agent-hook" in h.get("command", "") for h in e.get("hooks", []))]
    if len(kept) == len(pre):
        return
    settings["hooks"]["PreToolUse"] = kept
    if not kept:
        del settings["hooks"]["PreToolUse"]
        if not settings["hooks"]:
            del settings["hooks"]
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    print(f"commit-warden: agent gate removed from {settings_path}")


def install_agent(settings_path=Path(".claude") / "settings.json"):
    """Add the PreToolUse hook to this project's Claude Code settings, keeping what is there."""
    settings = json.loads(settings_path.read_text(encoding="utf-8")) if settings_path.exists() else {}
    pre = settings.setdefault("hooks", {}).setdefault("PreToolUse", [])
    ours = [entry for entry in pre if any("commit_warden agent-hook" in h.get("command", "")
                                          for h in entry.get("hooks", []))]
    if ours and all(entry.get("matcher") == MATCHER for entry in ours):
        print(f"commit-warden: agent gate already in {settings_path}")
        return
    for entry in ours:  # older installs matched only "Bash"
        entry["matcher"] = MATCHER
    if not ours:
        pre.append({"matcher": MATCHER, "hooks": [{"type": "command", "command": hook_command()}]})
    settings_path.parent.mkdir(exist_ok=True)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    print(f"commit-warden: agent gate on. Claude Code's package installs are now checked first ({settings_path})")
