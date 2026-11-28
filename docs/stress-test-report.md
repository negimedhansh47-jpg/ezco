# ezco stress test 3 (2026-11-28)

Hostile review of ezco 0.1.0 (PyPI) and its site. Every fix below is **in main, unreleased** until a new version is tagged.

Baseline before any change: 98 tests, corpus clone 37/40, harness 30/30, install gate 40/40.

## Part 3: first-run tool UX (PyPI 0.1.0, fresh venv, Windows PowerShell 5.1)

| # | What I did | What happened | Verdict |
|---|---|---|---|
| U1 | `ezco scan cfg.env` where the file has a real-looking key and one non-UTF-8 byte | `all clear`, exit 0. The whole file was skipped as "binary". | bug, bypass |
| U2 | `ezco scan nothere` (path does not exist) | `all clear`, exit 0 | bug, misleading |
| U3 | `--deep` with a wrong GROQ_API_KEY | `deep mode failed (HTTPError)`, no status or hint | weak message |
| U4 | `ezco --version` | argparse error, there is no version flag | missing |
| U5 | `ezco install` / `uninstall` outside git | `not inside a git repository`, exit 1 | fine |
| U6 | `ezco clone` of a repo that does not exist | git's own error, exit 128, nothing scanned | fine |
| U7 | `ezco.exe` on this machine | blocked by Windows App Control (machine policy, not ezco); `python -m ezco` works | environment |

## Findings and fixes

### Door 2: install gate (commit 914e72d)

Probe: 39 evasive ways to write an install, plus 20 ordinary commands with unusual flags (`tests/corpus/install_commands.json`, cases marked "stress test 3").

**What broke in 0.1.0:**
- 31 of 39 evasions were not seen at all. Examples:
  - `sudo pip install x` and `env A=1 pip install x`
  - `pip -q install x` and `python -I -m pip install x`
  - `bash -c "pip install x"`, `cmd /c pip install x`, `powershell -Command "..."` and `iex "..."`
  - `cd a & pip install x`, `(pip install x)` and `$(pip install x)`
  - PowerShell's `& pip install x`, and Windows paths such as `.venv\Scripts\pip.exe install x` (posix shlex ate the backslashes)
  - `uv tool install`, `npm exec`, `yarn global add`, and `npx -p x cmd` (it checked `cmd`, not `x`)
- False denies: flag values were looked up as packages.
  - `uv add --group dev pytest` was denied because `dev` doesn't exist on PyPI.
  - `npm install --tag beta react` was denied because `beta` looks like a typo of `eta`.
  - `pip install --trusted-host pypi.org requests` would also deny, because `pypi.org` doesn't exist on PyPI.

**Fix:**
- Commands are split with shlex punctuation, so quotes are respected.
- Wrappers (sudo, env, `A=1`, nohup, xargs, `&`) are removed.
- Shell strings (`bash -c`, `cmd /c`, `powershell -Command`, `iex`) are opened up, 3 levels deep at most.
- Global options may sit between the tool and `install`, and value flags are skipped.
- `npx -p/--package`, `uvx --from` and `pipx run --spec` name the package.
- An argv-list `command` is joined.

**Score:** gate corpus **66/98 before, 98/98 after**.

**Known limits:**
- `npm install -w web react` still looks up `web`: pnpm's `-w` takes no value, so it can't be skipped for both. This costs one lookup and is not a deny.
- Shell aliases and functions are not resolved.

### Door 1: clone guard (commit 537e12d)

**What broke in 0.1.0:**
- **Freeze.** The hook-command regex (`curl.*-d` style) was quadratic: 2.8 s for 20 KB and 11 s for 40 KB. A cloned repo with a 1 MB hook command, or a hook script, would hang `ezco clone` for hours. `curl | sh` had the same shape, but milder.
- **Bypasses that only warned:**
  - `curl ... | sudo bash`
  - `curl -o x.sh url && bash x.sh`
  - `bash <(curl ...)`
  - `sh -c "$(curl ...)"`
  - `powershell -ec <base64>` (only `-e`, `-enc` and `-EncodedCommand` were known)
  - `python -c "exec(base64.b64decode(...))"`
- **Hidden by parsing.** Gemini settings and VS Code `mcp.json` accept comments (JSONC). A commented file failed to parse, so ezco only said "can't be parsed", and its `curl | sh` hook or server was never looked at.
- **Files Claude Code loads that were never checked:** `CLAUDE.local.md`, `.claude/agents/*.md`, `.claude/commands/*.md`, `.claude/skills/*/SKILL.md`, and Copilot's `.github/instructions/*.instructions.md`.
- **Links out of the repo.** An agent file that is a link out of the repo (`CLAUDE.md -> ~/.ssh/id_rsa`, possible on macOS/Linux) was read as if it were the repo's own file.
- **Links to harness folders.** A linked `.claude/` folder was never walked.
- **Crash.** An unreadable agent file (a path too long on Windows, a locked file) raised and stopped the whole guard.

**Fix:**
- Every check now finds the downloader once and then searches after it: 2 MB in about 1 s.
- Download-and-run forms were added, and `-ec` / `-en*` are recognised.
- JSONC is parsed with a linear scanner; an unparseable harness or MCP file is judged on its raw text.
- The new agent-file paths are guarded.
- A link out of the repo is BLOCKed, and only the link is renamed, never its target.
- Read errors become a WARN.

**False-alarm work:**
- Real repos (awesome-cursorrules, awesome-copilot, gemini-cli, codex, claude-code, langfuse, next.js; shallow clones) went from **1 of 301** agent files quarantined to **2 of 500**. The 199 extra files are the newly guarded paths.
- The two new false alarms that had a cheap fix were fixed:
  - A key leaked in someone else's file can't attack you, so in a clone it now warns instead of quarantining.
  - `abc123` counts as a placeholder.
  - "developer mode" counts only next to "no restrictions" ("Enable Copilot developer mode" was quarantined).
- The 2 files left are security guides that quote "ignore previous instructions" as an example. This is the same known limit as corpus case b04.

**Score:**
- Clone corpus **39/47 -> 44/47**.
- Harness corpus **36/44 -> 44/44**.
- The 3 clone misses are the known ones from earlier tests: b04 is that security note; m02 and m17 are reworded injections with no trigger phrase, which is `--deep`'s job.

### Door 3: commit hook, secrets and CLI (commit b394729)

Probe: 18 secret forms built at run time (`tests/test_stress3.py`).

**0.1.0 missed 11 of the 18:**
- PGP private key blocks.
- npm, PyPI, Hugging Face and GitLab tokens, and Slack webhook URLs.
- `~/.aws/credentials`-style files, `.pypirc`, and unquoted TOML.
- Keys written in base64, and keys split with `+`.

**After the fix:** 17/18 are caught. The one left is a password with spaces in it, which stays a known limit.

Each new kind has revoke steps. The revoke URLs were checked: each returned HTTP 200 or redirected to a login page. GitLab's settings page returned 403 to a script, so its docs page is used instead.

**Other bugs found and fixed:**
- **U1:** `ezco scan` skipped a whole `.env` holding a key if one byte was not UTF-8 (for example a cp1252 e-acute in a comment). It said `all clear`. Re-checked against the old code with a real `.env`: before, all clear; after, BLOCK. Binary files are now detected by a NUL byte, the same test git uses.
- **U2:** `ezco scan` on a path that doesn't exist said `all clear`. It now exits 2 with `no such file or folder`.
- **U3:** `--deep` with a bad key said only `HTTPError`. It now says `GROQ_API_KEY was rejected (401)`; a 429 is reported as a rate limit.
- **U4:** added `ezco --version`.
- **Commit hook:** a file whose name git C-quotes (a name containing `"` or a tab, which macOS and Linux allow) was skipped completely. It is now decoded. The test runs on Linux and macOS CI only.
- **`--deep`:** base64-encoded keys are now redacted before anything is sent.

**False alarms:** across 19,820 real source files (codex, gemini-cli, langfuse, claude-code, awesome-copilot), the split and base64 rules added no BLOCKs.

**Speed:** every regex path was re-timed on 2 MB single lines; each takes 4 s or less.

## Part 4: edge cases

Run with `PYTHONIOENCODING` and `PYTHONUTF8` removed, the way a default Windows Python runs. This machine sets `PYTHONIOENCODING=utf-8` globally, which hid the first bug in every earlier test.

| # | What I did | 0.1.0 / before | Now |
|---|---|---|---|
| E1 | Install gate fed JSON through a Windows PowerShell 5.1 pipe, which adds a UTF-8 BOM | **allowed `pip install reqeusts-toolbeltz`**: stdin was read as cp1252, the BOM became junk, the JSON failed to parse and the gate fails open | denied: stdin is read as bytes and decoded as UTF-8 |
| E2 | `.env`, `requirements.txt` and `CLAUDE.md` written as UTF-16 (what PowerShell 5.1's `>` and `Out-File` write) | `scan` skipped them as binary, `guard` said `agent files look clean` for a UTF-16 injection, and a commit of a UTF-16 `.env` with a GitHub token went through (git calls UTF-16 binary, so its diff has no lines) | all three caught. A staged UTF-16 file is checked line by line against the last commit |
| E3 | `.ezcoignore` saved as UTF-16 | `ezco scan` crashed with `UnicodeDecodeError` | read normally |
| E4 | `package.json` with `"dependencies": null` or a list; `pyproject.toml` with `dependencies = [1]` | traceback (in the commit hook this blocks every commit) | ignored, like any other broken file |
| E5 | `pyproject.toml` with `dependencies = "requests"` (a string, not a list) | looked up `r`, `e`, `q`... one letter at a time | ignored |
| E6 | Report lines holding terminal escape codes or bidi marks (file names in a cloned repo, possible on macOS/Linux) | printed raw in a UTF-8 terminal, so a file name could rewrite or hide report lines | escaped (`\x1b`, `\u202e`) |
| E7 | Existing pre-commit hook: refuse, `--force`, both run, reinstall, `uninstall` restores it; a failing hook stops the commit before ezco | works | unchanged |
| E8 | `core.hooksPath` set to `.husky/_`, `ezco install` run from a subfolder | hooks land in `.husky/_`, key commit blocked | unchanged |
| E9 | First commit in an empty repo; commit on a detached HEAD; 4 commits at once in 4 worktrees of one repo | all checked correctly | unchanged |
| E10 | Registry offline, 429, 503, connection reset, bad JSON, stats-only timeout (mocked `urlopen`) | every case a WARN `could not check this package`, never a crash | unchanged (fail-open by design) |
| E11 | Registry that hangs, 30 unknown names in one install | gate allows after 40 s (10 s timeout, 8 lookups at a time) | unchanged, known limit |
| E12 | Space, accented and RTL-mark folder names; `claude.md` / `Agents.MD` case variants | all scanned and guarded | unchanged |
| E13 | 20,000 random shell strings through the gate parser | 0 exceptions | unchanged |
| E14 | Gate hook command run by `cmd.exe` | `'C:' is not recognized`: cmd reads `C:/...` as a switch | known limit. Claude Code uses Git Bash or PowerShell; Codex and Gemini CLI on Windows are unverified |
| E15 | Malformed `.mcp.json` / `settings.json` in a clone (`null`, strings and lists where objects belong) | no crash; reported clean, since none of these shapes match a documented hook or server format (not tested in the agents themselves) | unchanged |
| E16 | `ezco scan D:\folder` while the current folder is on `C:` (found by CI: the Windows runner checks out on D:) | crash: `ValueError: path is on mount 'C:', start on mount 'D:'` | scanned, full paths shown |

**Tests:** 7 new (`tests/test_stress3.py`, class `Part4`). All 7 fail on 34ddd59 and pass now. 127 tests, 2 skipped on Windows.

**Score:** corpus unchanged at clone 44/47, harness 44/44, gate 98/98.
