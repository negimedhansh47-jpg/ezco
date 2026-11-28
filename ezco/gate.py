"""Install-time gate: stop an AI agent's `pip install fake-pkg` BEFORE it runs.

A malicious package can run code the moment it is installed, so catching it at commit
time is too late. This runs as a pre-shell-command hook (Claude Code, Codex, Gemini CLI)
on every command the agent wants to run, and answers "deny" with the reason for the agent.
It also denies `git commit --no-verify`, which would skip the commit hook."""

import itertools
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

from ezco import mcp_check, packages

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
    (("uv", "tool", "install"), "pypi"), (("yarn", "global", "add"), "npm"), (("npm", "exec"), "npm"),
    (("npm", "x"), "npm"), (("bun", "x"), "npm"), (("yarn", "install"), "npm"),
]
INSTALLERS.sort(key=lambda item: -len(item[0]))
RUNNERS = {("uvx",), ("pipx", "run"), ("npx",), ("bunx",), ("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"),
           ("npm", "x"), ("bun", "x")}  # only the first name is a package
RUNNER_PACKAGE_FLAGS = {"-p", "--package", "--from", "--with", "--spec"}  # npx -p pkg cmd: pkg is the package, cmd a program
PROGRAM_FLAGS = RUNNER_PACKAGE_FLAGS - {"--with"}  # uvx --with extra black: black is still a package
FLAGS_WITH_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                    "--extra-index-url", "-t", "--target", "--prefix", "-p", "--package", "--registry", "--python",
                    "--trusted-host", "--only-binary", "--no-binary", "-f", "--find-links", "--cache-dir", "--src",
                    "--root", "--platform", "--python-version", "--implementation", "--abi", "--progress-bar", "--log",
                    "--proxy", "--retries", "--timeout", "--exists-action", "--cert", "--client-cert",
                    "--upgrade-strategy", "-C", "--config-settings", "--index", "--group", "-G", "--optional",
                    "--extra", "--filter", "--workspace", "--tag", "--loglevel", "--cwd", "--dir", "--directory",
                    "--save-prefix", "--omit", "--include", "-X", "-W"}
# Words that run the command after them: `sudo pip install x`, `env A=1 pip install x`, PowerShell's `& pip ...`
WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "command", "exec", "xargs", "nice", "&", "call", "start"}
WRAPPER_VALUE = {"-u", "--user", "-g", "-n", "-I", "-L", "-P"}  # sudo -u root, nice -n 10, xargs -n 1 / -I {}
# Shells that run a command given as a string: `bash -c "pip install x"`, `cmd /c ...`, `iex "..."`
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh", "iex", "invoke-expression"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "--command", "-commandwithargs"}
SEPARATOR = set("();<>|&`$")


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


def open_quote(line, quote=None):
    """The quote still open at the end of `line` (None if none), given the one open at its start."""
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            quote = None if c == quote else quote
            i += c == "\\" and quote == chr(34)  # \" inside "..." doesn't close it
        elif c in "'" + chr(34):
            quote = c
        elif c == "#":
            break  # comment, as shlex reads it
        else:
            i += c == "\\"
        i += 1
    return quote


HEREDOC = re.compile(r"""(?<!<)<<(?!<)(-?)\s*(['"]?)([\w.-]+)\2""")


def real_opener(before):
    """True if a << or @' after the text `before` is real shell syntax: not in a comment, not in a quote
    (except "$(cat <<EOF ...)", the commit shape Claude Code uses). Unsure = no, and the body is read as before."""
    quote = open_quote(before)
    return "#" not in before and (quote is None or quote == chr(34) and "$(" in before)


RUNS_TEXT = SHELLS | {"eval", "source", "."}


def dequote_bodies(text):
    """Remove the quote marks from heredoc and here-string bodies, so an apostrophe (don't) can't open a quote that
    hides or invents commands. The lines are still read one by one, as in 0.2.0 (a body may be a script that runs:
    cat > i.sh, ssh host, source). A body inside a quote left open (git commit -m @' or -m "$(cat <<EOF) stays one
    argument, and its lines are also copied after that quote closes when they may run: a shell, eval, source or
    iex on the first or closing line, a $x = assignment, or $( and backtick lines in <<EOF and @" bodies."""
    lines, i = text.splitlines(), 0
    if len(lines) > 2000:
        return text  # shortcut: the terminator search is quadratic on a crafted command, upgrade if it matters
    runs = lambda line: any(w == "." or Path(w).stem.lower() in RUNS_TEXT for w in re.split(r"[\s;|&()]+", line))
    while i < len(lines):
        line, ends = lines[i], []
        # real_opener rescans the line per <<, so at most 20 per line and none on huge lines (stays fast)
        for m in itertools.islice(HEREDOC.finditer(line if len(line) <= 20000 else ""), 20):
            if real_opener(line[:m.start()]):
                ends.append((lambda s, w=m[3], tabs=m[1]: (s.lstrip("\t") if tabs else s) == w, not m[2]))
        tail = line.rstrip()
        if tail[-2:] in ("@'", "@" + chr(34)) and real_opener(tail[:-2]):
            ends.append((lambda s, q=tail[-1]: s.startswith(q + "@"), tail[-1] == chr(34)))
        wrapped, j, copies = open_quote(line) is not None, i + 1, []
        for is_end, expands in ends:
            k = next((k for k in range(j, len(lines)) if is_end(lines[k])), None)
            if k is None:
                break  # never ends: read the lines as before
            lines[j:k] = [re.sub("['" + chr(34) + "]", "", s) for s in lines[j:k]]
            run = runs(line) or runs(lines[k]) or re.match(r"\s*\$?\w+\s*=", line)
            copies += [s for s in lines[j:k] if wrapped and (run or expands and ("$(" in s or "`" in s))]
            j = k + 1
        if copies:  # after the line that closes the quote, so they are read as commands of their own
            n, quote = i, open_quote(line)
            while quote and n + 1 < len(lines):
                n += 1
                quote = open_quote(lines[n], quote)
            lines[n + 1:n + 1] = copies
            j = max(j, n + 1 + len(copies))
        i = j
    return "\n".join(lines)


def logical_lines(text):
    """Lines, but a quote left open joins the next lines (heredoc and here-string commit messages)."""
    lines, i, join = text.splitlines(), 0, True
    while i < len(lines):
        j, quote = i, open_quote(lines[i]) if join else None
        while quote and j + 1 < len(lines):
            j += 1
            quote = open_quote(lines[j], quote)
        if quote:  # never closes: read line by line from here, as before (also keeps this linear)
            j, join = i, False
        yield "\n".join(lines[i:j + 1])
        i = j + 1


def simple_commands(text, depth=0):
    """Yield the words of every simple command in a shell line: split at ; && || | & ( ) $( ` and newlines,
    with wrappers (sudo, env A=1, &) removed and `bash -c "..."` style strings opened up (3 levels at most)."""
    text = dequote_bodies(text)  # first: a body line ending in \ must not swallow its terminator
    # line continuation: bash \ and PowerShell `, after a space so a path like C:\dir\ at a line end stays a path
    text = re.sub(r"(?<=\s)[\\`]\r?\n", " ", text)
    # Windows paths: posix shlex would eat the backslashes in C:\Python\python.exe
    text = re.sub(r"(?<=[\w.:])\\(?=[\w.])", "/", text).replace("`", " ; ")
    for line in logical_lines(text):
        try:
            if len(line) > 20000:
                raise ValueError  # shlex builds tokens char by char: quadratic on a huge quoted string
            lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:  # unclosed quote: split roughly rather than see nothing
            tokens = [t.strip("\"'{}") for t in re.split(r"\s+|(&&|\|\||[;|&()])", line) if t and t.strip("\"'{}")]
        words = []
        for token in tokens + [";"]:
            if not set(token) <= SEPARATOR:
                words.append(token)
                continue
            while words and (re.match(r"^\w+=", words[0]) or Path(words[0]).stem.lower() in WRAPPERS
                             or (words[0].startswith("-") and words[0] not in SHELL_FLAGS)):
                words = words[2:] if words[0] in WRAPPER_VALUE else words[1:]
            first = Path(words[0]).stem.lower() if words else ""
            if first in SHELLS and depth < 3:
                flag = next((i for i, w in enumerate(words) if w.lower() in SHELL_FLAGS), 0 if first[0] == "i" else None)
                if flag is not None:
                    yield from simple_commands(" ".join(words[flag + 1:]), depth + 1)
            elif words:
                yield words
            words = []


def match(words, prefix):
    """Index just past `prefix` in words, letting global options sit in between
    (pip -q install, python -I -m pip install, py -3.12 -m pip). None if it doesn't match."""
    if not words or Path(words[0]).stem.lower() != prefix[0]:
        return None
    i = 1
    for part in prefix[1:]:
        while i < len(words) and words[i].startswith("-") and words[i].lower() != part:
            i += 2 if words[i] in FLAGS_WITH_VALUE else 1
        if i >= len(words) or words[i].lower() != part:
            return None
        i += 1
    return i


def parse_install(command):
    """Return (name, ecosystem) for every package a shell command would install."""
    found = []
    for words in simple_commands(command):
        for prefix, ecosystem in INSTALLERS:
            start = match(words, prefix)
            if start is None:
                continue
            runner = prefix in RUNNERS
            rest, skip_next, flagged, program = words[start:], False, [], False
            for i, word in enumerate(rest):
                flag, _, value = word.partition("=")
                if skip_next:
                    skip_next = False
                elif runner and flag in RUNNER_PACKAGE_FLAGS:
                    flagged.append(value or (rest[i + 1] if i + 1 < len(rest) else ""))
                    skip_next, program = not value, program or flag in PROGRAM_FLAGS
                elif word in FLAGS_WITH_VALUE:
                    skip_next = True
                elif not word.startswith("-"):
                    if program:
                        break  # npx -p pkg cmd: cmd is a program from pkg
                    name = package_name(word, ecosystem)
                    if name:
                        found.append((name, ecosystem))
                    if runner:
                        break  # the rest are arguments to the tool, not packages
            found += [(n, ecosystem) for n in map(lambda s: package_name(s, ecosystem), flagged) if n]
            break
    return found


def dependency_files(command):
    """Files an install reads its packages from: `pip install -r X` reads X, a bare `npm install` package.json."""
    files = []
    for words in simple_commands(command):
        for prefix, ecosystem in INSTALLERS:
            start = match(words, prefix)
            if start is None:
                continue
            rest, names, skip = words[start:], [], False
            for i, word in enumerate(rest):
                if ecosystem != "pypi":
                    pass  # pnpm -r means recursive, not a file
                elif word in ("-r", "--requirement") and i + 1 < len(rest):
                    files.append(rest[i + 1])
                elif word.startswith("--requirement="):
                    files.append(word.partition("=")[2])
                elif word.startswith("-r") and len(word) > 2 and not word.startswith("--"):
                    files.append(word[2:])  # pip -rreqs.txt
                if skip:
                    skip = False
                elif word in FLAGS_WITH_VALUE:
                    skip = True
                elif not word.startswith("-"):
                    names.append(word)
            if ecosystem == "npm" and prefix[-1] in ("install", "i") and not names:
                files.append("package.json")
            break
    return files


def added_dependencies(path):
    """(name, ecosystem) a dependency file lists that its last committed version didn't: what the agent just
    added, like the commit hook's added lines. A file git doesn't know yet counts as all new."""
    npm = path.name == "package.json"

    def names(text):
        try:
            found = packages.parse_package_json(text) if npm else packages.parse_requirements(text)
        except (ValueError, AttributeError, TypeError):  # broken file: npm/pip will complain themselves
            return set()
        return {(n, "npm" if npm else "pypi") for n in found}

    try:
        text = mcp_check.decode(path.read_bytes()).lstrip(chr(0xFEFF))
    except OSError:
        return []
    if not npm and re.search(r"^\s*(-i|--index-url|--extra-index-url)\b", text, re.M):
        return []  # packages may come from a private index, where a PyPI 404 proves nothing
    try:
        old = subprocess.run(["git", "show", "HEAD:./" + path.name], cwd=path.parent, capture_output=True)
        before = names(mcp_check.decode(old.stdout).lstrip(chr(0xFEFF))) if old.returncode == 0 else set()
    except OSError:  # no git
        before = set()
    return sorted(names(text) - before)


# git commit options that take the next word as their value (so `-m "-n x"` is a message, not -n)
COMMIT_VALUE_LONG = {"--message", "--file", "--author", "--date", "--reuse-message", "--reedit-message", "--fixup",
                     "--squash", "--template", "--cleanup", "--trailer", "--pathspec-from-file"}
NO_VERIFY = ("ezco blocked this commit: --no-verify / -n turns off the commit hooks that check it. Fix what the "
             "hook reported, or ask the user: if they want the hooks skipped, they run the commit themselves.")


def skips_hooks(command):
    """True if a `git commit` in the shell line turns its hooks off with --no-verify or -n (also inside -anm)."""
    for words in simple_commands(command):
        start = match(words, ("git", "commit"))
        if start is None:
            continue
        skip, rest = False, iter(words[start:])
        for word in rest:
            flag = word.split("=", 1)[0]
            if word == "--":
                break  # pathspecs after this
            if flag in COMMIT_VALUE_LONG:
                if "=" not in word:
                    next(rest, None)
            elif len(flag) >= 9 and "--no-verify".startswith(flag):
                skip = True  # git accepts unique abbreviations; --no-ver could still be --no-verbose
            elif flag == "--verify":
                skip = False  # the last one wins
            elif re.match(r"-[^-]", word):
                for i, letter in enumerate(word[1:]):
                    skip = skip or letter == "n"
                    if letter in "mFCctSu":  # takes a value: the rest of the group, or the next word (S/u: attached only)
                        if i == len(word) - 2 and letter not in "Su":
                            next(rest, None)
                        break
        if skip:
            return True
    return False


# harness -> (project hook file, event before a tool runs, matcher for its shell tool). From each tool's docs
# (docs/research-harnesses.md). No Cursor: its docs don't say whether answering "allow" skips the user's own
# approval prompt, and a gate that auto-approves every command would make Cursor less safe.
HARNESSES = {
    "claude": (Path(".claude") / "settings.json", "PreToolUse", "Bash|PowerShell"),
    "codex": (Path(".codex") / "hooks.json", "PreToolUse", "Bash"),
    "gemini": (Path(".gemini") / "settings.json", "BeforeTool", "run_shell_command"),
}
MARK = "ezco agent-hook"
# The agent waits on every command, so give up sooner on a hanging registry (30 names: 20 s, not 40 s). Real
# lookups here never came near it: 0 of 36 failed even at 3 s. A timeout means "could not check", so: allow.
GATE_TIMEOUT = 5


def agent_hook(stdin=sys.stdin, harness="claude", fail_closed=False):
    """Pre-shell-command hook. Answers with JSON on stdout and exit 0, the deny format every supported harness
    documents, so it works whichever shell runs it (exit codes get changed by PowerShell). Fails open on its own
    errors, unless fail_closed: then an install it could not check is denied too."""
    lines, wanted = [], set()
    packages.TIMEOUT, packages.STRICT_NEW = GATE_TIMEOUT, True  # one hook call per process, so this changes nothing else
    try:
        # Bytes, not text: stdin's text mode uses the locale codepage (cp1252), which turned the BOM Windows
        # PowerShell adds into junk, so the JSON failed to parse and 0.1.0 allowed every install.
        raw = stdin.buffer.read() if hasattr(stdin, "buffer") else stdin.read()
        text = mcp_check.decode(raw) if isinstance(raw, bytes) else raw
        event = json.loads(text.lstrip(chr(0xFEFF)))
        command = event.get("tool_input", {}).get("command", "")
        command = shlex.join(command) if isinstance(command, list) else command  # some harnesses send argv lists
        if skips_hooks(command):
            lines.append(NO_VERIFY)
        wanted = set(parse_install(command))
        for name in dependency_files(command):  # relative to the agent's folder (Claude Code sends cwd)
            wanted.update(added_dependencies(Path(event.get("cwd") or ".") / name))
        blocks = [f for f in packages.check_packages(sorted(wanted))
                  if f["severity"] == "BLOCK" or fail_closed and f["reason"].startswith(packages.UNCHECKED)]
        if blocks:
            lines += [f"ezco blocked this install: {f['where']}: {f['reason']}" for f in blocks]
            lines.append("Do not install it. Use the real package name (check pypi.org / npmjs.com), "
                         "or ask the user before installing anything unknown. If the user wants it, they can run the install themselves.")
    except Exception as error:
        if fail_closed and wanted:  # unreadable input stays allowed: we can't tell it is an install, and denying would block ls
            lines.append(f"ezco could not check this install ({type(error).__name__}) and is set to --fail-closed. "
                         "Ask the user to run it themselves.")
    if not lines:
        if harness == "gemini":
            print("{}")  # Gemini parses stdout as JSON; its docs allow with {}
        return 0
    reason = "\n".join(lines)
    print(reason, file=sys.stderr)
    if harness == "gemini":
        print(json.dumps({"decision": "deny", "reason": reason}))
    else:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": reason}}))
    return 0


def hook_command(harness="claude", fail_closed=False):
    # Forward slashes work in sh, bash, PowerShell and cmd.exe /C (what Codex uses on Windows, inferred from its
    # source, not live-tested; cmd tested here, quoted
    # spaced path too). Quotes only when needed: PowerShell can't run a quoted path without `&`, and `&` would
    # break bash, which Claude Code may use on Windows.
    python = sys.executable.replace("\\", "/")
    python = python if " " not in python else chr(34) + python + chr(34)
    if harness == "gemini" and python[0] == chr(34) and sys.platform == "win32":
        python = "& " + python  # Gemini CLI always runs hooks in PowerShell on Windows (core/src/utils/shell-utils.ts)
    return (f"{python} -m ezco agent-hook" + ("" if harness == "claude" else f" --for {harness}")
            + (" --fail-closed" if fail_closed else ""))  # a flag, not an env var: an env var may never reach the hook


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


def install_agent(settings_path=None, harness="claude", fail_closed=False):
    """Add our pre-shell-command hook to this project's settings for that harness, keeping what is there."""
    path, event, matcher = HARNESSES[harness]
    settings_path = settings_path or path
    settings = load(settings_path)
    groups = settings.setdefault("hooks", {}).setdefault(event, [])
    wanted = {"matcher": matcher, "hooks": [{"type": "command", "command": hook_command(harness, fail_closed)}]}
    if [g for g in groups if ours(g)] == [wanted]:
        print(f"ezco: agent gate already in {settings_path}")
        return
    groups[:] = [g for g in groups if not ours(g)] + [wanted]  # also replaces older installs (Bash-only, exit-code hack)
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    name = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI"}[harness]
    print(f"ezco: agent gate on. {name}'s package installs are now checked first, and git commit --no-verify is denied ({settings_path})"
          + ("\n  Codex asks you to review and trust new hooks before they run." if harness == "codex" else ""))
