# ezco stress test 3 (2026-11-28)

Hostile review of ezco 0.1.0 (PyPI) and its site. Every fix below shipped in **ezco 0.2.0** (PyPI, Nov 28, 2026), except the "Proposals" section and the heredoc fix, which are in **ezco 0.2.1** (PyPI, Nov 28, 2026).

This is a log from Nov 28, so its numbers are from that day. For the current state, see the README and [CHANGELOG.md](../CHANGELOG.md).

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
- Real repos (awesome-cursorrules, awesome-copilot, gemini-cli, codex, claude-code, langfuse, next.js; shallow clones) went from **1 of 301** agent files quarantined to **2 of 500** (run on 537e12d, before the Part 4 change to byte reads). The 199 extra files are the newly guarded paths.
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

## Part 4: edge cases (commits 2644b66, 691333f)

Run with `PYTHONIOENCODING` and `PYTHONUTF8` removed, the way a default Windows Python runs. This machine sets `PYTHONIOENCODING=utf-8` globally, which hides E1 in any test run here.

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
| E11 | Registry that hangs, 30 unknown names in one install | gate allows after 40 s (10 s timeout, 8 lookups at a time) | known limit. 0.2.1: 5 s timeout in the gate (proposal 5), so about 20 s (worked out, not timed against a hanging server) |
| E12 | Space, accented and RTL-mark folder names; `claude.md` / `Agents.MD` case variants | all scanned and guarded | unchanged |
| E13 | 20,000 random shell strings through the gate parser | 0 exceptions | unchanged |
| E14 | Gate hook command run by `cmd.exe` | `'C:' is not recognized`: cmd reads `C:/...` as a switch | known limit. **Narrowed 2026-11-28:** this happens only when `C:/...` comes after a pipe inside the cmd line (`cmd /c "echo {} \| C:/.../python.exe ..."`). At the start of the line, the way Codex runs hooks (`cmd.exe /C "<command>"`, JSON on stdin; inferred from its source, not live-tested), it works |
| E15 | Malformed `.mcp.json` / `settings.json` in a clone (`null`, strings and lists where objects belong) | no crash; reported clean, since none of these shapes match a documented hook or server format (not tested in the agents themselves) | unchanged |
| E16 | `ezco scan D:\folder` while the current folder is on `C:` (found by CI: the Windows runner checks out on D:) | crash: `ValueError: path is on mount 'C:', start on mount 'D:'` | scanned, full paths shown |

**Tests:** 7 new (`tests/test_stress3.py`, class `Part4`). All 7 fail on 34ddd59 and pass now. 127 tests, 2 skipped on Windows.

**Score:** corpus unchanged at clone 44/47, harness 44/44, gate 98/98. Rerun with every case file written with Windows CRLF line ends (files are now read as bytes, so `\r` is no longer stripped): the same 44/47 and 44/44, with the same 3 misses.

## Part 1: site UX (commit 69c3a24)

Checked in a real browser at 1920, 1280, 768 and 375 wide, plus a reading of `style.css` and `script.js`.

- **Bug, fixed:** at 768 and 375 wide, the "Which agents it watches" heading and the whole table card ran off the right edge and were cut off. Its grid column grew to the table's 34rem minimum, so the table's own sideways scroll never started. The fix is `grid-template-columns: minmax(0, 1fr)`. The heading now wraps and the table scrolls inside its card.
- No page-level sideways scroll at any width.
- **Contrast:** the lowest text pair is 6.47:1 (red `[BLOCK]` on near-black), so AA passes. Gradient text and the amber slab were checked by eye.
- **Keyboard:** Tab order is skip link, logo, 3 section links, GitHub, Copy, table, Copy, 2 links. Every stop shows a 3px amber outline.
- **JS off / reduced motion:** content is hidden for the reveal only under a `.js` class, which the script sets only when motion is allowed. Reduced motion turns every animation and transition off, and the terminal shows its full output without JS.
- **Slow network:** fonts use `display=swap`, and the script loads last.
- **Links:** every in-page anchor exists. All external links, the live site, its CSS and JS, Google Fonts and the PyPI page return 200.
- **No console errors.**
- **Copy button:** the clipboard is blocked inside the test browser, so only the fallback ("Select and copy") was seen. The success path is not verified.

## Part 2: claims vs real output (commit 69c3a24)

Every command shown on the site, README and video script was rerun.

- **Shown output was trimmed but labelled "Real output".** The terminal and the gate snippet now match the real output word for word.
- **Bottom command would fail for a pip user.** `python demo/make_trap_repo.py` only exists in a clone of the repo. The command now starts with `git clone ... ; cd ezco`, and the README says so.
- **Video commit beat failed on 0.1.0.** In stock Windows PowerShell 5.1, `echo reqeusts-toolbeltz > requirements.txt` writes UTF-16. 0.1.0 let that commit through with `2 warning(s), nothing blocking` (bug E2). Re-checked: 0.2.0 blocks it. The script now warns about this and adds the missing `git init`.
- **False claims fixed in the README:**
  - "works in cmd": not true (E14).
  - "a key in a cloned agent file is a BLOCK": it warns since 537e12d.
  - "doesn't check `.claude/commands`, skills": these are checked since 537e12d.
- **Numbers updated:** README, Devpost and site now show 127 tests, the clone/harness/gate corpora 44/47, 44/44 and 98/98, and 2 of 500 real agent files quarantined. The old "0 false alarms on 271" is kept only as a dated 0.1.0 result. Each place says the numbers are for 0.2.0, which is not released.
- **Cache:** the site asset version is bumped to `?v=5`.

## Proposals, not built

These would be new kinds of behaviour, not fixes to an existing claim. Medhansh decides.

1. **Gate denies `git commit --no-verify` from an agent.** Today an agent can skip the commit hook with one flag. The cost is a new rule in the gate, and it could annoy people who use the flag on purpose. **BUILT 2026-11-28 for 0.2.1 (unreleased), on Medhansh's yes:** `gate.skips_hooks` catches `--no-verify`, its abbreviations down to `--no-veri`, and `-n`, also inside groups like `-anm`. It skips the values of value-taking flags (`-mn` is the message n). `--verify` after it turns the deny off again. Review found that every test was one line, while Claude Code commits with a heredoc message: `--no-verify` after the message was missed, a backticked mention inside the message was wrongly denied, and `pip install \` + a name on the next line hid the install (also in 0.2.0). Fixed once in `gate.simple_commands`: a quote left open joins the next lines (`gate.logical_lines`), and a `\` or `` ` `` continuation after a space is joined. Speed same or better than 0.2.0 on 200k-line hostile input (1 MB heredoc 18 s -> 1 s). Gate corpus 98/98 -> 106/106, clone and harness corpora unchanged (44/47, 44/44), 131 tests. Pipe-tested only, not live in Claude Code. Not caught: `git -c core.hooksPath=...`, git aliases, scripts that commit. New limits (regressions from 0.2.0, which read every line on its own): anything inside a multi-line quoted string is now read as one argument, not as commands. Known shapes: (a) in PowerShell a double-quoted path ending in a backslash (`cd "C:\dir\"`) reads as a still-open quote, because `\"` is an escape in sh; if a later line has an odd quote that closes it, the install lines in between are missed (with no later quote, or a later pair of quotes, the install is still seen); (b) in a random fuzz of 20,000 multi-line commands, 33a043a and 0.2.1 both see fewer installs than 0.2.0 in about 1,300, mostly because a stray quote now joins the lines after it. The apostrophe shapes found by review after this was built are **fixed** (see "Heredoc and here-string bodies" below).
2. **Gate reads `pip install -r requirements.txt` and `npm install` with no arguments.** Today the gate sees only names typed in the command. A file the agent just wrote is checked only at commit time, which is after the install ran. **BUILT 2026-11-28 for 0.2.1:** `gate.dependency_files` + `gate.added_dependencies`. Only names not in the file's last committed version are checked; files with `--index-url` are skipped. Live check through the real CLI with real registries: a fake name added to a committed `requirements.txt` and to a new `package.json` was denied (0.8 s, 1.2 s); the unchanged file was allowed (0.5 s). 134 tests, corpus unchanged (44/47, 44/44, 106/106).
3. **More dependency sections:** Poetry `[tool.poetry.dependencies]`, PEP 735 `[dependency-groups]`, and `package.json` `optionalDependencies` / `peerDependencies`. **BUILT 2026-11-28 for 0.2.1** in `packages.parse_pyproject` / `parse_package_json` (shared by commit hook, scan and gate). Poetry entries with path, git, url, file or source are skipped; `include-group` entries and non-table values are ignored. 135 tests, corpus unchanged.
4. **A gate command that works under `cmd.exe`,** if Codex or Gemini CLI turn out to use cmd on Windows. This needs their docs or a live test first. **CHECKED 2026-11-28, small fix for 0.2.1:** from their source code, Codex runs hooks with `cmd.exe /C "<command>"` (codex-rs/hooks/src/engine/command_runner.rs; inferred from that one file, not traced end to end) and Gemini CLI with `powershell -NoProfile -NonInteractive -Command` (packages/core/src/utils/shell-utils.ts). Run the same way here, the existing `C:/.../python.exe` command works under cmd, also quoted with a space in the path, so the old "cmd can't run it" limit was **wrong** and no cmd change was needed. The one real failure was Gemini plus a Python folder with a space (PowerShell needs `&` before a quoted path): the Gemini hook now adds `& ` on Windows when the path is quoted. Not live-tested inside Codex or Gemini themselves.
5. **A faster give-up on a hanging registry,** for example a 3 s timeout inside the gate only. First decided NOT to build, on a **wrong measurement**: the 1.5-3.5 s figures were whole lookups including cold start (two requests each), but `urlopen`'s timeout is per socket wait (connect, each read), not a cap on the whole lookup. **Re-measured and BUILT 2026-11-28 for 0.2.1:** with the timeout forced to 3 s, 0 of 36 cold lookups failed or lost their download counts (12 real, typo-like and fake names, 8 in parallel, 3 runs), and the full gate corpus (114 cases at the time) scored 114/114 three times. Control: forced to 0.05 s, 11 of 12 failed, so the probe does see failures. The gate now uses 5 s per socket wait (`gate.GATE_TIMEOUT`, set in `gate.agent_hook`), leaving margin for slower networks than this one. The commit hook and `scan` keep 10 s (`packages.TIMEOUT`). A timeout still means "could not check", so: allow. 138 tests, corpus unchanged (44/47, 44/44, 114/114 at the time).

### Heredoc and here-string bodies (0.2.1, commits 892bd58, f467933)

Review of proposal 1's multi-line reader found that an apostrophe inside a body opened a quote:

- `git commit -m @'` / `Fix: don't crash` / `'@ --no-verify` was **allowed** (the flag was missed).
- The same message without the flag, but with a body line `git commit --no-verify is denied`, was **denied**.
- `npm install x` between two heredocs with apostrophes (`cat > a.md <<'EOF'` / `don't` / `EOF`) was **not seen**. 0.2.0 saw it.

**First fix (892bd58), wrong:** blank the bodies, with exceptions when a shell reads them. Review and a differential against v0.2.0 showed that this hid installs 0.2.0 saw in 15 of 18 shapes: a heredoc written to a script and then run (`cat > i.sh <<EOF` ... `bash i.sh`), `ssh host <<EOF`, `eval "$(cat <<EOF`, `source /dev/stdin`, `sudo -s`, a pipe to `sh` after the body, a here-string saved in `$c` and run with `iex $c`. It also lost `-n` after a here-string with a shell on its closing line.

**Fix (f467933):** `gate.dequote_bodies` runs first in `gate.simple_commands`. It removes only the quote marks from heredoc bodies (`<<EOF`, `<<'EOF'`, `<<-EOF`) and PowerShell here-string bodies (`@'`, `@"`), up to their closing line. Body lines are still read one by one, as in 0.2.0. A body inside a quote that is still open (`git commit -m @'`, `-m "$(cat <<EOF`) stays one argument. Its lines are also copied after the line where that quote closes when something may run them: a shell, `eval`, `source` or `iex` on the first or closing line, an assignment (`$c = @'`), or `$(...)` / backtick lines in `<<EOF` and `@"` bodies. The `<<` or `@'` only counts outside comments and quotes (except `"$(cat <<EOF`), and only when its closing line exists.

**Checked:** the 18 shapes, with 0 losses against v0.2.0 and 33a043a. A fuzz of 20,000 random multi-line commands gave 0 exceptions in all three. Against 33a043a, 0.2.1 sees 131 more installs and 21 fewer; in the 4 of the 21 I read, the install sat inside a here-string body, which PowerShell also treats as text. Limits: over 2000 lines, or past 20 `<<` on one line, bodies are not dequoted (the closing-line search is quadratic; 2000 lines take 0.2 s). A heredoc body outside any quote that starts with `git commit -n` is denied, a false deny if it is only text.

**Tests:** 1 new test method with 25 shapes. **Score:** 14 new gate corpus cases. With 892bd58's code they scored 110/114, then 114/120 once the 6 differential shapes were added. Now 120/120. Clone and harness unchanged (44/47, 44/44). 138 tests.

## Remaining limits

- Reworded injections with no trigger phrase (corpus m02, m17) need `--deep`. A security guide that quotes an attack gets quarantined (b04, and 2 of 500 real files).
- A password with spaces in it is not caught.
- The gate fails open. Offline or a hanging registry means allow, after up to 10 s per socket wait (5 s from 0.2.1) per 8 unknown names.
- Shell aliases and functions are not resolved by the gate. `npm install -w web react` looks up `web` once.
- The gate hook command runs under `cmd.exe /C` (the way Codex runs hooks on Windows, inferred from its source), but not after a pipe inside a cmd line. Codex and Gemini CLI are still not live-tested.
- Live gate tests were done only in Claude Code on Windows, on a machine with `PYTHONIOENCODING=utf-8` set, so they could not have shown E1. Whether Claude Code itself sends the hook JSON with a BOM is **unverified**: E1 was shown with a PowerShell pipe. Codex and Gemini CLI are untested live.
- If Python is installed in a folder with a space (`C:\Program Files\Python312`), the gate's hook command is quoted, and PowerShell can't run a quoted path without `&`: the gate doesn't run there. Checked with one PowerShell command; the usual per-user install (`AppData\Local\Programs\Python`) has no space.
- Malformed hook or server shapes in a clone are reported clean. Whether an agent would still run them is untested.
- Multi-line quoted strings are read as one argument from 0.2.1 (see proposal 1): a `"C:\dir\"` path with an odd quote on a later line hides the installs in between, and a stray quote can join the lines after it.
- About 1 MB of tiny commands (`<<a <<a ...` on many lines) keeps the gate busy for minutes, in 0.2.0 too: each of about a million commands is matched against 30 installer patterns. The agent's hook time limit then ends the gate, and the command is allowed. Not fixed.
- Everything above "Proposals" is released as 0.2.0 (`pip install -U ezco`). Proposals 1-5 and the heredoc fix are in 0.2.1 (released Nov 28, 2026), and were tested by piping hook JSON only, not live inside an agent.
