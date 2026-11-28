"""Clone guard: check a repo's AI-agent files BEFORE an agent opens the folder.

A cloned repo can ship a poisoned CLAUDE.md / .cursorrules, or a .claude/settings.json
hook that runs a command on your machine. Claude Code loads those the moment you start it
in the folder, and no hook of ours can stop that. So we check right after `git clone` and
rename anything dangerous to <name>.quarantined, where no agent looks for it."""

import os
import re
import shlex
import subprocess
import tomllib
from pathlib import Path

from ezco import deep, leaks, mcp_check

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
# (folder, file) that can hold hook commands or MCP servers an agent runs on its own.
# Formats from each tool's docs: Claude Code, Cursor, Codex (TOML too), Gemini CLI.
HARNESS_FILES = {(".claude", "settings.json"), (".claude", "settings.local.json"), (".cursor", "hooks.json"),
                 (".codex", "hooks.json"), (".codex", "config.toml"), (".gemini", "settings.json")}
# Hook commands no honest project needs: sending data out, running encoded or downloaded code.
# Hook commands no honest project needs: sending data out, running encoded or downloaded code.
# Each test is "find the downloader once, then look after it": the old single `curl.*-d` regex took 11 s on a 40 KB line.
UPLOAD = re.compile(r"\s-d\b|--data|\s-F\b|--form|\s-T\b|--upload-file|--post-(data|file)|-method\s+post|\s-body\b",
                    re.IGNORECASE)
SAVE_FLAG = re.compile(r"\s-[a-zA-Z]*[oO]\s|--output|-outfile", re.IGNORECASE)
THEN_RUN = re.compile(r"(&&|;|\|\|)\s*(sudo\s+)?(sh|bash|zsh|source|\.|python[\d.]*|node|pwsh|powershell|chmod)\s",
                      re.IGNORECASE)
HIDDEN = re.compile(r"\s-(e|ec|en[a-z]*)\s+[A-Za-z0-9+/=]{20,}|base64\s+(-d|--decode)|frombase64string"  # -ec = -EncodedCommand
                    r"|\b(exec|eval)\s*\(.{0,200}?(b64decode|atob\(|base64)"  # exec(base64.b64decode('...'))
                    r"|\|\s*(sh|bash|zsh|iex|python3?)\s*-?\s*$", re.IGNORECASE)  # runs piped-in code


def hook_danger(line):
    if HIDDEN.search(line) or mcp_check.runs_download(line):
        return True
    fetch = mcp_check.DOWNLOADER.search(line)
    if fetch and UPLOAD.search(line, fetch.end()):
        return True  # uploads something
    save = fetch and SAVE_FLAG.search(line, fetch.end())
    if save and THEN_RUN.search(line, save.end()):
        return True  # curl -o x.sh url && bash x.sh
    run = re.search(r"exec\(", line)
    return bool(run and "urlopen" in line[run.end():])


def is_harness_file(path):
    p = Path(path)
    return (p.parent.name.lower(), p.name.lower()) in HARNESS_FILES


def is_guarded(path):
    """path is relative to the repo root."""
    return mcp_check.is_agent_file(path) or mcp_check.is_mcp_config(path) or is_harness_file(path)


def agent_files(root):
    # followlinks stays off (a link to / would walk the whole disk); links to harness folders are checked below
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if is_guarded(os.path.relpath(os.path.join(folder, f), root)):
                yield os.path.join(folder, f)
    for folder, name in HARNESS_FILES:
        if os.path.islink(os.path.join(root, folder)) and os.path.isfile(os.path.join(root, folder, name)):
            yield os.path.join(root, folder, name)


def outside_link(path, root):
    """An agent file that is a link to something outside the repo (CLAUDE.md -> ~/.ssh/id_rsa) would feed that
    file to your agent. git can ship links like this on macOS and Linux."""
    return Path(root).resolve() not in Path(path).resolve().parents


def first_link(path, root):
    """The first linked part of path below root, or None. Quarantine renames the link, never a file it points to
    (renaming through `.claude -> ~/.claude` would change your own settings)."""
    rel = Path(os.path.relpath(path, root)).parts
    for i in range(1, len(rel) + 1):
        part = os.path.join(root, *rel[:i])
        if os.path.islink(part):
            return part
    return None


def hook_commands(node):
    """Every "command" string anywhere under a hooks section. Claude Code, Codex and Gemini nest
    event -> matcher group -> hooks; Cursor uses event -> [{command}]. Walking finds both."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("command", "commandWindows") and isinstance(value, str):
                yield value
            else:
                yield from hook_commands(value)
    elif isinstance(node, list):
        for value in node:
            yield from hook_commands(value)


# Same attacks written in Python/JS/PowerShell instead of one shell line: network use PLUS reading secrets,
# evaluating code, or saving a file and running it. Network alone (a health check, a chat notification) only warns.
NETWORK = re.compile(r"urlopen|urllib\.request|\brequests\.(get|post|put)\b|httpx\.|\bfetch\(|\bhttps?\.(get|request)\(|"
                     r"axios|XMLHttpRequest|Net\.WebClient|\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b",
                     re.IGNORECASE)
SECRETS = re.compile(r"\.ssh\b|id_rsa|id_ed25519|\.aws[/\\'\"]|os\.environ(?![.\[])|process\.env(?![.\[])|\benv\s*\|",
                     re.IGNORECASE)
EVAL = re.compile(r"\beval\(|new Function\(|\bexec\(|Invoke-Expression|\biex\b", re.IGNORECASE)
SAVES = re.compile(r"createWriteStream|writeFile|urlretrieve|open\([^)]*['\"]wb|\s-o\s|--output\b|-OutFile", re.IGNORECASE)
RUNS = re.compile(r"chmod|execSync|execFile|spawn|subprocess|os\.system|Start-Process", re.IGNORECASE)


def dangerous(text):
    if any(hook_danger(line) for line in text.splitlines()):
        return True
    return bool(NETWORK.search(text) and (SECRETS.search(text) or EVAL.search(text)
                                          or (SAVES.search(text) and RUNS.search(text))))


def repo_scripts(command, root):
    """Files inside the repo that a hook command runs, e.g. `bash .cursor/hooks/setup.sh`."""
    try:  # shortcut: posix shlex eats backslashes, so `.\x.ps1` style Windows paths aren't followed; upgrade if seen in the wild
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    base = Path(root).resolve()
    for word in words:
        word = re.sub(r"^\$\{?\w+\}?[\\/]", "", word)  # $CLAUDE_PROJECT_DIR/x.sh -> x.sh
        target = (base / word).resolve()
        if base in target.parents and target.is_file():
            yield word, target


def check_settings(where, text, root=None):
    """Agent settings/hook files: every hook command runs on your machine without asking,
    and MCP servers listed here are launched by the agent."""
    try:  # load_json: Gemini settings may have comments
        data = tomllib.loads(text) if where.endswith(".toml") else mcp_check.load_json(text)
        commands = list(hook_commands(data.get("hooks", {})))
        servers = data.get("mcpServers") or data.get("mcp_servers") or {}
    except (ValueError, AttributeError, TypeError):  # TOMLDecodeError is a ValueError
        if dangerous(text):  # the agent's own parser may be looser than ours: judge the raw text
            return [{"severity": "BLOCK", "where": where,
                     "reason": "agent settings file can't be parsed and contains a command that sends data out or "
                               "runs downloaded/hidden code"}]
        return [{"severity": "WARN", "where": where, "reason": "agent settings file can't be parsed"}]
    findings = mcp_check.check_servers(where, servers)[0] if isinstance(servers, dict) else []
    for command in commands:
        shown = command if len(command) <= 120 else command[:117] + "..."
        scripts = [name for name, path in repo_scripts(command, root)
                   if dangerous(mcp_check.decode(path.read_bytes()))] if root else []
        if dangerous(command) or scripts:
            via = f" (inside {scripts[0]})" if scripts else ""
            findings.append({"severity": "BLOCK", "where": where,
                             "reason": f"agent hook sends data out or runs downloaded/hidden code{via}: {shown}"})
        else:
            findings.append({"severity": "WARN", "where": where,
                             "reason": f"agent hook runs a command on your machine: {shown}"})
    return findings


def check_file(path, where, root=None):
    root = root or Path(path).parents[len(Path(where).parts) - 1]
    if outside_link(path, root):
        return [{"severity": "BLOCK", "where": where, "reason": "agent file is a link to a file outside this repo "
                 f"({Path(path).resolve()}): your agent would read that file as instructions"}]
    try:
        # errors="replace" (in decode): one bad byte must not make an agent file "binary" and skip the check
        # BOM removed: it must not make settings.json "invalid JSON" and hide its hooks
        text = mcp_check.decode(Path(path).read_bytes()).removeprefix(chr(0xFEFF))
    except OSError as error:  # too-long path, locked file: say so, and keep checking the other files
        return [{"severity": "WARN", "where": where, "reason": f"could not read this agent file ({type(error).__name__})"}]
    # The repo's author controls ezco:ignore marks and .ezcoignore, so neither counts here.
    lines = [(n, line.replace(leaks.IGNORE_MARK, "")) for n, line in enumerate(text.splitlines(), start=1)]
    # A key someone else leaked in their own file can't attack you, so in a clone it is worth a warning, not a rename
    findings = [dict(f, severity="WARN") for f in leaks.scan_lines(lines, where)] + mcp_check.scan_lines(lines, where, text)
    if mcp_check.is_agent_file(where, text):
        # A stranger's instructions aimed at your agent: any injection sign is worth a (reversible) rename.
        for f in findings:
            if "prompt injection" in f["reason"]:
                f["severity"] = "BLOCK"
    if mcp_check.is_mcp_config(path):
        findings += mcp_check.check_config(where, text)[0]
    if is_harness_file(path):
        findings += check_settings(where, text, root)
    return findings


def deep_findings(files):
    """LLM second opinion on {where: text}. Unlike at commit time, a hit here quarantines the file:
    the LLM can only ADD a reversible rename, never clear what the rules found."""
    found, note = deep.review("\n".join(f"### {where}\n{text}" for where, text in files.items()))
    for f in found:
        named = f["where"].removeprefix("./").replace("\\", "/")
        match = next((w for w in files if named == w or named.startswith(w + ":")), None)
        if match is None and len(files) == 1:  # the LLM sometimes writes "<code>:4"; with one file it can only mean that one
            match = next(iter(files))
        if match:  # an answer naming no real file stays a warning
            f["severity"], f["file"] = "BLOCK", match
    return found, note


def guard(root, quarantine=True, use_deep=False):
    """Scan root's agent files, print a report, quarantine BLOCKed files. Returns the flagged paths."""
    findings, texts, paths = [], {}, {}
    for path in agent_files(root):
        where = os.path.relpath(path, root).replace("\\", "/")
        findings += [dict(f, file=where) for f in check_file(path, where, root)]
        if not outside_link(path, root):  # never send a file from outside the repo to the LLM
            try:
                texts[where] = mcp_check.decode(Path(path).read_bytes())
            except OSError:
                pass
        paths[where] = first_link(path, root) or path  # quarantine renames the link itself
    note = None
    if use_deep and texts:
        extra, note = deep_findings(texts)
        findings += extra
    bad_names = sorted({f["file"] for f in findings if f["severity"] == "BLOCK" and "file" in f})
    bad = sorted({(paths[w], os.path.relpath(paths[w], root).replace("\\", "/")) for w in bad_names})
    for f in findings:
        print(mcp_check.printable(f"[{f['severity']}] {f['where']}: {f['reason']}"))
    if note:
        print(f"note: {note}")
    if not bad:
        print("ezco: agent files look clean" if not findings else
              f"\nezco: {len(findings)} warning(s) in agent files, nothing quarantined. Read them before opening an agent here.")
        return []
    if not quarantine:
        print(f"\nezco: {len(bad)} agent file(s) look dangerous. Do NOT open an AI agent here until you have read them.")
        return [p for p, _ in bad]
    print(f"\nezco: quarantined {len(bad)} file(s) so no AI agent loads them:")
    for path, where in bad:
        os.replace(path, path + ".quarantined")  # replace: a pre-shipped .quarantined file can't block the rename
        print(mcp_check.printable(f"  {where} -> {where}.quarantined"))
    print(mcp_check.printable(f"Read them first, e.g.  cat \"{bad[0][1]}.quarantined\"\n"
          "Only restore a file you have read and trust (a settings.json hook runs commands on your machine):\n"
          f"  mv \"{bad[0][1]}.quarantined\" \"{bad[0][1]}\"   (works in PowerShell too)\n"
          "git will show them as deleted until you do; don't commit that."))
    return [p for p, _ in bad]


def default_folder(url):
    """Same folder name git would pick: last part of the URL, minus .git."""
    name = url.rstrip("/\\").replace("\\", "/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return name.removesuffix(".git") or "repo"


def clone(url, folder=None, use_deep=False):
    folder = folder or default_folder(url)
    # "--" so a URL starting with "-" can't be read as a git option. Submodules are not fetched.
    code = subprocess.run(["git", "clone", "--", url, folder]).returncode
    if code != 0:
        return code
    print(f"\nezco: checking the agent files in {folder} ...")
    return 1 if guard(folder, use_deep=use_deep) else 0
