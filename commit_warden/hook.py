"""Everything that talks to git: what is staged, and installing the pre-commit hook."""

import fnmatch
import os
import re
import subprocess
import sys
from pathlib import Path

HOOK_MARK = "# installed by commit-warden"


def git(*args):
    """Run git and return its output. utf-8 on purpose: Windows' default codepage would
    mangle hidden Unicode characters and the hidden-text check would silently miss them."""
    result = subprocess.run(["git", "-c", "core.quotepath=false", *args],
                            capture_output=True, encoding="utf-8", errors="replace")
    return result.returncode, result.stdout


def staged_files():
    _, out = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    return [p for p in out.split("\0") if p]


def staged_text(path):
    """The version of the file that is about to be committed (not the one on disk)."""
    _, out = git("show", f":{path}")
    return out


def head_text(path):
    """The file as it was in the last commit, or '' (new file, or the repo's first commit)."""
    code, out = git("show", f"HEAD:{path}")
    return out if code == 0 else ""


def added_lines():
    """{path: [(line_number, text), ...]} for every line this commit adds."""
    _, diff = git("diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR")
    result, path, line_number = {}, None, 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None  # "+++ /dev/null" = deleted
        elif line.startswith("@@"):
            line_number = int(re.search(r"\+(\d+)", line).group(1))
        elif line.startswith("+") and path:
            result.setdefault(path, []).append((line_number, line[1:]))
            line_number += 1
    return result


def ignore_patterns(root="."):
    """Read .wardenignore: one path or glob per line, e.g. `demo/` or `*.min.js`."""
    path = Path(root) / ".wardenignore"
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]


def is_ignored(path, patterns):
    path = path.replace("\\", "/")
    if path.startswith("./"):
        path = path[2:]
    return any(fnmatch.fnmatch(path, p) or path.startswith(p.rstrip("/") + "/") for p in patterns)


def hook_path():
    code, out = git("rev-parse", "--git-path", "hooks/pre-commit")
    if code != 0:
        sys.exit("commit-warden: not inside a git repository")
    return Path(out.strip())


def install(force=False):
    path = hook_path()
    if path.exists() and HOOK_MARK not in path.read_text(encoding="utf-8", errors="replace") and not force:
        sys.exit(f"commit-warden: {path} already exists and isn't ours. Re-run with --force to replace it.")
    python = sys.executable.replace("\\", "/")  # forward slashes work in Git for Windows' sh too
    path.parent.mkdir(parents=True, exist_ok=True)
    # newline="\n": a Windows CRLF line ending would break the #!/bin/sh line
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f'#!/bin/sh\n{HOOK_MARK}\nexec "{python}" -m commit_warden hook\n')
    os.chmod(path, 0o755)
    print(f"commit-warden: installed. Every `git commit` in this repo is now checked. ({path})")


def uninstall():
    path = hook_path()
    if path.exists() and HOOK_MARK in path.read_text(encoding="utf-8", errors="replace"):
        path.unlink()
        print("commit-warden: hook removed")
    else:
        print("commit-warden: no commit-warden hook found")
