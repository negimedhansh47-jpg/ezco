"""Command line: `ezco scan <files or folders>`, `ezco install`, `ezco uninstall`.
`ezco hook` is what git runs before each commit."""

import argparse
import importlib.metadata
import os
import re
import sys
from pathlib import Path

from ezco import clone, deep, gate, hook, leaks, mcp_check, packages

ENV_FILE = re.compile(r"^\.env(\.(?!example$|sample$|template$)[\w.-]+)?$")  # .env, .env.local; not .env.example
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next"}


def is_dependency_file(path):
    name = Path(path).name
    return name in ("package.json", "pyproject.toml") or (name.startswith("requirements") and name.endswith(".txt"))


def dependencies_in(path, text):
    """Return (name, ecosystem) pairs from a dependency file, or [] for other files."""
    name = Path(path).name
    if not is_dependency_file(path):
        return []
    text = text.lstrip("\ufeff")  # PowerShell 5.1 and Notepad add a BOM; it broke the first name and all of JSON
    if name.endswith(".txt"):
        return [(n, "pypi") for n in packages.parse_requirements(text)]
    try:
        if name == "pyproject.toml":
            return [(n, "pypi") for n in packages.parse_pyproject(text)]
        return [(n, "npm") for n in packages.parse_package_json(text)]
    except (ValueError, AttributeError, TypeError):  # TypeError: "dependencies": null crashed the commit hook
        return []  # empty or broken file: pip/npm itself will complain about that


def text_checks(lines, path, full_text):
    return leaks.scan_lines(lines, path) + mcp_check.scan_lines(lines, path, full_text)


def walk(paths, ignore):
    """Yield every file under the given files/folders, skipping junk folders and .ezcoignore."""
    for p in paths:
        if os.path.isdir(p):
            # a folder you name yourself is always scanned, even if .ezcoignore lists it
            rules = [] if hook.is_ignored(os.path.join(p, "x"), ignore) else ignore
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for f in files:
                    try:
                        full = os.path.relpath(os.path.join(root, f))
                    except ValueError:  # Windows: a folder on another drive (D:\ from C:\) has no relative path
                        full = os.path.join(root, f)
                    if not hook.is_ignored(full, rules):
                        yield full
        else:
            yield p  # a file you name yourself is always scanned


def scan(paths):
    """Check whole files on disk. Returns (findings, deps, text for --deep)."""
    findings, deps, review = [], [], []
    for path in walk(paths, hook.ignore_patterns()):
        try:
            data = Path(path).read_bytes()
        except OSError:
            continue  # unreadable file
        if b"\0" in data[:8000] and data[:2] not in mcp_check.UTF16_BOMS:
            continue  # binary (git's own test); decoding it would invent "hidden Unicode" out of random bytes
        # errors="replace": one cp1252 byte used to make the whole file "binary" and hide the keys in it
        text = mcp_check.decode(data)
        findings += text_checks(list(enumerate(text.splitlines(), start=1)), path, text)  # list: both checks read it
        deps += dependencies_in(path, text)
        if mcp_check.is_mcp_config(path):
            config_findings, config_deps = mcp_check.check_config(path, text)
            findings += config_findings
            deps += config_deps
        review.append(f"### {path}\n{text}")
    return findings, deps, "\n".join(review)


def staged():
    """Check only what this commit adds. Returns (findings, deps, text for --deep)."""
    ignore = hook.ignore_patterns()
    findings, deps, review = [], [], []
    added = hook.added_lines()
    for path in hook.staged_files():
        if path not in added and hook.staged_bytes(path)[:2] in mcp_check.UTF16_BOMS:
            # git calls UTF-16 binary, so its diff shows no lines: take the lines that weren't in the last commit
            old = set(hook.head_text(path).splitlines())
            added[path] = [(n, t) for n, t in enumerate(hook.staged_text(path).splitlines(), start=1) if t not in old]
    for path, lines in added.items():
        if hook.is_ignored(path, ignore):
            continue
        findings += text_checks(lines, path, hook.staged_text(path))
        # redact each line before the "n: " prefix, which stopped the line-start API_KEY=... rule matching
        review.append(f"### {path}\n" + "\n".join(f"{n}: {leaks.redact(t)}" for n, t in lines))
    for path in hook.staged_files():
        if hook.is_ignored(path, ignore):
            continue
        if ENV_FILE.match(Path(path).name):
            findings.append({"severity": "WARN", "where": path,
                             "reason": ".env files hold secrets and shouldn't be committed. Add .env to "
                                       f".gitignore and run: git rm --cached \"{path}\""})
        if is_dependency_file(path):  # only packages this commit ADDS, so old ones aren't re-checked
            old = set(dependencies_in(path, hook.head_text(path)))
            deps += [d for d in dependencies_in(path, hook.staged_text(path)) if d not in old]
        if mcp_check.is_mcp_config(path):
            config_findings, config_deps = mcp_check.check_config(path, hook.staged_text(path))
            findings += config_findings
            deps += config_deps
    return findings, deps, "\n".join(review)


def print_report(findings, notes, in_hook):
    if not findings:
        print("ezco: all clear")
    for f in findings:
        print(mcp_check.printable(f"[{f['severity']}] {f['where']}: {f['reason']}"))
        if "fix" in f:
            if f["fix"]["url"]:
                print(f"        revoke at: {f['fix']['url']}")
            print(f"        {f['fix']['steps']}")
    for note in notes:
        print(f"note: {note}")
    blocks = sum(f["severity"] == "BLOCK" for f in findings)
    if blocks:
        print(f"\n{len(findings)} problem(s), {blocks} blocking")
    elif findings:
        print(f"\n{len(findings)} warning(s), nothing blocking" + (" - commit allowed" if in_hook else ""))
    if blocks and in_hook:
        print("Commit blocked. Fix the BLOCK items above, or if one is a false alarm:\n"
              "  - add '# ezco:ignore' to that line, or add the path to .ezcoignore\n"
              "  - skip the check once (a person, not an AI agent): git commit --no-verify")


def version():
    try:
        return importlib.metadata.version("ezco")
    except importlib.metadata.PackageNotFoundError:
        return "unknown (not installed)"


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):  # not there when stdout is redirected to a StringIO
        sys.stdout.reconfigure(errors="backslashreplace")  # odd filenames must never crash the report
    parser = argparse.ArgumentParser(prog="ezco", description="Guards AI coding agents at clone, install and commit time")
    parser.add_argument("--version", action="version", version=f"ezco {version()}")
    # metavar + no help= on `hook`/`agent-hook`: git and Claude Code run those, people don't, so --help hides them
    sub = parser.add_subparsers(dest="command", required=True, metavar="{scan,install,uninstall,clone,guard}")
    scan_cmd = sub.add_parser("scan", help="scan files or folders now")
    scan_cmd.add_argument("paths", nargs="*", default=["."])
    scan_cmd.add_argument("--deep", action="store_true", help="also ask an LLM (needs GROQ_API_KEY)")
    hook_cmd = sub.add_parser("hook")  # what git runs before each commit
    hook_cmd.add_argument("--deep", action="store_true")
    install_cmd = sub.add_parser("install", help="turn on the check for every commit in this repo")
    install_cmd.add_argument("--force", action="store_true", help="replace an existing pre-commit hook")
    install_cmd.add_argument("--agent", nargs="?", const="claude", choices=[*gate.HARNESSES, "all"],
                             help="also check an AI agent's package installs before they run "
                                  "(claude by default; codex, gemini or all)")
    install_cmd.add_argument("--fail-closed", action="store_true",
                             help="with --agent: also deny an install the gate could not check (registry down, timeout)")
    sub.add_parser("uninstall", help="remove every ezco hook from this repo")
    agent_cmd = sub.add_parser("agent-hook")  # what the agent runs before each shell command
    agent_cmd.add_argument("--for", dest="harness", choices=list(gate.HARNESSES), default="claude")
    agent_cmd.add_argument("--fail-closed", action="store_true")
    deep_help = "also ask an LLM; its hits quarantine too (needs GROQ_API_KEY)"
    clone_cmd = sub.add_parser("clone", help="git clone, then quarantine dangerous AI-agent files before you open it")
    clone_cmd.add_argument("url")
    clone_cmd.add_argument("folder", nargs="?")
    clone_cmd.add_argument("--deep", action="store_true", help=deep_help)
    guard_cmd = sub.add_parser("guard", help="check a folder's AI-agent files (CLAUDE.md, .cursorrules, hooks...)")
    guard_cmd.add_argument("folder", nargs="?", default=".")
    guard_cmd.add_argument("--no-quarantine", action="store_true", help="only report, don't rename files")
    guard_cmd.add_argument("--deep", action="store_true", help=deep_help)
    args = parser.parse_args(argv)

    if args.command == "agent-hook":
        return gate.agent_hook(harness=args.harness, fail_closed=args.fail_closed)
    if args.command == "clone":
        return clone.clone(args.url, args.folder, use_deep=args.deep)
    if args.command == "guard":
        if not os.path.isdir(args.folder):
            print(f"ezco: no folder called {args.folder}")
            return 2
        return 1 if clone.guard(args.folder, quarantine=not args.no_quarantine, use_deep=args.deep) else 0
    if args.command == "install":
        result = hook.install(args.force) or 0
        for harness in (gate.HARNESSES if args.agent == "all" else [args.agent] if args.agent else []):
            gate.install_agent(harness=harness, fail_closed=args.fail_closed)
        return result
    if args.command == "uninstall":
        for harness in gate.HARNESSES:
            gate.uninstall_agent(harness=harness)
        return hook.uninstall() or 0

    in_hook = args.command == "hook"
    missing = [] if in_hook else [p for p in args.paths if not os.path.exists(p)]
    if missing:
        print(f"ezco: no such file or folder: {', '.join(missing)}")  # 0.1.0 said "all clear" here
        return 2
    findings, deps, review_text = staged() if in_hook else scan(args.paths)
    findings += packages.check_packages(sorted(set(deps)))
    notes = []
    # git can't pass flags to a hook, so deep mode in a commit is turned on with EZCO_DEEP=1
    if (args.deep or os.environ.get("EZCO_DEEP") == "1") and review_text:
        deep_findings, note = deep.review(review_text)
        findings += deep_findings
        notes.append(note)
    print_report(findings, notes, in_hook)
    # exit code 1 tells git to stop the commit
    return 1 if any(f["severity"] == "BLOCK" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
