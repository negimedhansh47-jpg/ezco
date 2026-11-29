"""Everything that talks to git: what is staged, and installing the pre-commit hook."""

import codecs
import fnmatch
import os
import re
import subprocess
import sys
from pathlib import Path

from ezco import mcp_check

HOOK_MARK = "# installed by ezco"


def git(*args):
    """Run git and return its output. utf-8 on purpose: Windows' default codepage would
    mangle hidden Unicode characters and the hidden-text check would silently miss them."""
    result = subprocess.run(["git", "-c", "core.quotepath=false", *args],
                            capture_output=True, encoding="utf-8", errors="replace")
    return result.returncode, result.stdout


def staged_files():
    _, out = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    return [p for p in out.split("\0") if p]


def staged_bytes(path):
    """The version of the file that is about to be committed (not the one on disk), as bytes."""
    return subprocess.run(["git", "show", f":{path}"], capture_output=True).stdout


def staged_text(path):
    return mcp_check.decode(staged_bytes(path))


def head_text(path):
    """The file as it was in the last commit, or '' (new file, or the repo's first commit)."""
    result = subprocess.run(["git", "show", f"HEAD:{path}"], capture_output=True)
    return mcp_check.decode(result.stdout) if result.returncode == 0 else ""


def added_lines():
    """{path: [(line_number, text), ...]} for every line this commit adds."""
    # fixed prefixes: diff.noprefix / diff.mnemonicPrefix in the user's config made every name miss "b/"
    _, diff = git("diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR",
                  "--src-prefix=a/", "--dst-prefix=b/")
    result, path, line_number, header = {}, None, 0, False
    # split("\n"), not splitlines(): that also splits at U+2028 and \x0c inside a line, hiding the rest of it
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            header = True
        elif header and line.startswith("+++ "):  # outside a header, "+++ x" is an added line "++ x"
            # git adds a trailing tab when the filename has a space; "+++ /dev/null" = deleted file
            name = line[4:].rstrip("\t")
            if name.startswith('"'):  # names with " \ tab or newline come C-quoted: "b/a\"b.env"; 0.1.0 skipped them
                name = codecs.escape_decode(name[1:-1].encode("utf-8"))[0].decode("utf-8", errors="replace")
            path = name[2:] if name.startswith("b/") else None
        elif line.startswith("@@"):
            header = False
            line_number = int(re.search(r"\+(\d+)", line).group(1))
        elif line.startswith("+") and path:
            result.setdefault(path, []).append((line_number, line[1:]))
            line_number += 1
    return result


def ignore_patterns(root="."):
    """Read .ezcoignore: one path or glob per line, e.g. `demo/` or `*.min.js`."""
    path = Path(root) / ".ezcoignore"
    if not path.exists():
        return []
    lines = mcp_check.decode(path.read_bytes()).splitlines()  # strict UTF-8 crashed on a PowerShell-written file
    return [ln.strip().lstrip(chr(0xFEFF)) for ln in lines if ln.strip() and not ln.startswith("#")]


def is_ignored(path, patterns):
    path = path.replace("\\", "/")
    if path.startswith("./"):
        path = path[2:]
    return any(fnmatch.fnmatch(path, p) or path.startswith(p.rstrip("/") + "/") for p in patterns)


def hook_path(name="pre-commit"):
    code, out = git("rev-parse", "--git-path", f"hooks/{name}")
    if code != 0:
        sys.exit("ezco: not inside a git repository")
    return Path(out.strip())


HOOK_SCRIPT = """#!/bin/sh
{mark}
PY="{python}"
OLD="{old}"
# run the hook that was here before ezco (kept as pre-commit.old), if any
if [ -f "$OLD" ]; then "$OLD" "$@" || exit $?; fi
if [ ! -f "$PY" ]; then
  echo "ezco: can't find Python at $PY (was it moved or deleted?)"
  echo "Run 'ezco install' again, or skip the check once with: git commit --no-verify"
  exit 1
fi
exec "$PY" -m ezco hook
"""


OLD_HOOK_MARK = "# installed by commit-warden"  # the tool's name before it became ezco


def is_ours(path):
    if not path.exists():
        return False
    text = path.read_text(encoding="utf-8", errors="replace")
    return HOOK_MARK in text or OLD_HOOK_MARK in text


def install(force=False):
    path = hook_path()
    old = path.with_name("pre-commit.old")
    if path.exists() and not is_ours(path):
        if not force:
            sys.exit(f"ezco: {path} already exists and isn't ours.\n"
                     "Re-run with --force: your hook will be kept as pre-commit.old and still run first.")
        if old.exists():
            sys.exit(f"ezco: {old} already exists too. Move one of them yourself first, so nothing is lost.")
        path.rename(old)
        print(f"ezco: your existing hook was saved as {old.name} and will still run first")
    action = "updated" if is_ours(path) else "installed"
    path.parent.mkdir(parents=True, exist_ok=True)
    # forward slashes work in Git for Windows' sh too
    script = HOOK_SCRIPT.format(mark=HOOK_MARK, python=sys.executable.replace("\\", "/"),
                                old=str(old.resolve()).replace("\\", "/"))
    # newline="\n": a Windows CRLF line ending would break the #!/bin/sh line
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    os.chmod(path, 0o755)
    print(f"ezco: {action}. Every `git commit` in this repo is now checked. ({path})")
    install_post_merge()


POST_MERGE_SCRIPT = """#!/bin/sh
{mark}
# after `git pull`: re-check AI-agent files the pull brought in. Warns only, never fails.
"{python}" -m ezco guard --no-quarantine . || true
"""


def install_post_merge():
    path = hook_path("post-merge")
    if path.exists() and not is_ours(path):
        print(f"ezco: {path} already exists and isn't ours, so agent files won't be re-checked after git pull")
        return
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(POST_MERGE_SCRIPT.format(mark=HOOK_MARK, python=sys.executable.replace("\\", "/")))
    os.chmod(path, 0o755)
    print("ezco: agent files (CLAUDE.md, .cursorrules...) are re-checked after every git pull")


def uninstall():
    post_merge = hook_path("post-merge")
    if is_ours(post_merge):
        post_merge.unlink()
    path = hook_path()
    if not is_ours(path):
        print("ezco: no ezco hook found")
        return
    path.unlink()
    old = path.with_name("pre-commit.old")
    if old.exists():
        old.rename(path)
        print("ezco: hook removed, your previous hook is back in place")
    else:
        print("ezco: hook removed")
