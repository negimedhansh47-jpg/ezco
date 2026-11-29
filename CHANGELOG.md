# Changelog

Newest first. Every date is 2026. Test numbers are from the day each version shipped.

## 0.2.4 (Nov 29)

Bug fixes from a code review. 150 tests.

Three ways a leaked key could get past the commit hook:
- An added line starting with `++ ` shows up as `+++ ` in git's diff. The hook took it for a file header and skipped the rest of that file.
- A U+2028 or form-feed character inside a line hid everything after it on that line.
- With `diff.noprefix` or `diff.mnemonicPrefix` in your git config, every file was skipped.

Other fixes:
- `--deep` at commit time sent unquoted `API_KEY=...` lines without redacting them. Redaction now runs line by line.
- `user:pass@localhost.evil.com` was skipped as if it were a local database.
- `PASSWORD=... # comment` in a `.env` wasn't caught.
- An MCP config with `"args": null` crashed the hook.
- `http://localhost.evil.com` and `HTTP://...` didn't get the plain-http warning.
- `uvx foo~=1.0` was looked up as a package called `foo~`.
- A `.env` file with a non-UTF-8 byte crashed `--deep`.
- A timeout while reading download stats marked a real package as "could not check", which `--fail-closed` then denied.

Corpora: clone 44/47, harness 44/44. The install-gate corpus scored between 117 and 120 out of 120 across several runs, on both 0.2.3 and 0.2.4. The misses were different cases each time: a registry lookup that times out is allowed on purpose. It was 120/120 earlier the same day.

## 0.2.3 (Nov 29)

Added `~/.ezco-allow`, a list of package names you trust (see the README). Before this, a real new package could only be installed by running the install yourself. 145 tests.

## 0.2.2 (Nov 29)

The install gate now denies a package that exists but is brand new and barely used: first published less than 30 days ago, with under 500 downloads last week or no download record yet. In 0.2.1 that was only a warning unless the name also looked like a typo. At commit time and in `scan` it's still a warning, because by then the install has already happened.

A package with no download record now counts as 0 downloads instead of unknown. So a typo-like name with no record is now a BLOCK everywhere.

ezco tripped this rule itself. On its first day on PyPI, `pip install -U ezco` was denied as a typo of `ecos` with no download record, so ezco now treats its own name as known.

How strict it is (measured Nov 28):
- 0 of 199 sampled PyPI packages ranked 5,001 to 15,000 would be denied.
- 1 of 250 sampled npm packages outside the top 5,000 would be denied.
- All 20 of the newest PyPI packages were denied, and most of them are probably real projects.
- About 20 of 31 real PyPI packages aged 1 to 29 days were under 500 downloads a week.

Not caught: a name registered more than 30 days ago, or one whose download count was pushed past 500. Brand-new packages with no visible users already showed about 25 to 400 downloads a week, probably from mirrors and bots (not verified).

When the download count can't be fetched, the install is allowed. That happens when pypistats.org or npm's downloads API fails or rate-limits; npm refused 113 of 160 requests sent 8 at a time in one test.

Also added `ezco install --agent --fail-closed`. It denies installs the gate couldn't check: registry down or too slow, no download count for a brand-new package, or the gate crashing after it read the install. It was tested with the registry unreachable: denied with the flag, allowed without it. Commands like `ls`, and input the gate can't read, are allowed either way. If Python or ezco is missing, or the agent kills the hook on its own timeout, the agent decides what happens. Not live-tested inside an agent.

144 tests. Live-tested in Claude Code and Gemini CLI.

## 0.2.1 (Nov 28)

- The gate denies an agent's `git commit --no-verify`, and `-n`, including inside `-anm`. It stops the one-flag escape, but not `git -c core.hooksPath=...`, deleting the hook, a git alias or a script that commits.
- Multi-line commands are read the way the shell reads them:
  - A heredoc or here-string commit message is one argument.
  - A `\` or `` ` `` line continuation no longer hides a package on the next line. 0.2.0 had that bug too.
  - Quote marks inside heredoc and here-string bodies are ignored, so an apostrophe (`don't`) can't hide a `--no-verify` or an install that comes later.
  - Body lines are still read as commands, because a body is often a script that runs (`cat > i.sh <<EOF` then `bash i.sh`, `ssh host <<EOF`).
  - A body inside an open quote (`git commit -m @'...'@`, `-m "$(cat <<EOF ...)"`) counts as the message. It's also read as commands when something may run it: a shell, `eval`, `source` or `iex` on its first or last line, a `$c = @'` assignment, or `$(...)` lines.
  - My first attempt blanked these bodies entirely. A comparison against 0.2.0 showed that lost 15 of 18 shapes it used to catch, so I replaced it.
- The gate waits 5 s per network wait instead of 10 s. The commit hook keeps 10 s. A timeout still means allow.
- `pip install -r file` and `uv pip install -r` now read that file, and a bare `npm install`, `pnpm install`, `yarn install` or `bun install` reads `package.json`. Only names added since the file's last commit are checked. A file with `--index-url` or `--extra-index-url` is skipped (private index).
- More dependency sections are read: `pyproject.toml` `[dependency-groups]`, Poetry dependencies, dev-dependencies and groups, and `package.json` `optionalDependencies` and `peerDependencies`.
- Windows shells were checked from each tool's source code. Claude Code uses Git Bash or PowerShell, Gemini CLI uses PowerShell, and Codex uses `cmd.exe /C`. The Codex part is inferred from one file (`codex-rs/hooks/src/engine/command_runner.rs`) and was never live-tested.
- The Gemini hook adds `& ` for a Python path with a space in it.

138 tests. Install-gate corpus 120/120. The 22 new cases were written by the sessions that built and fixed these rules, not by an independent agent.

## 0.2.0 (Nov 28)

Every fix from stress test 3 ([docs/stress-test-report.md](docs/stress-test-report.md)):
- 31 ways to sneak an install past the gate.
- 11 missed secret formats: npm, PyPI, Hugging Face, GitLab, Slack webhooks, PGP keys, keys split with `+` or hidden in base64.
- More agent files checked: `CLAUDE.local.md`, `.claude/agents`, `.claude/commands`, `.claude/skills`, Copilot `*.instructions.md`.
- A Windows bug where PowerShell piped the hook input with a byte-order mark and the gate let everything through.
- A hardcoded key in a cloned agent file is now a warning, not a quarantine: someone else's leaked key can't attack you.

127 tests. Clone corpus 44/47, harness 44/44, install gate 98/98. The original 70 repo cases score 67/70; the `s3_*` cases were added by the session that fixed them. On 500 real agent files from 7 public repos, 2 were quarantined, both security guides that quote "ignore previous instructions" as an example.

## 0.1.0 (Nov 28, first PyPI release; built Nov 27)

- 99 of 107 hand-labelled cases correct, written by a separate AI agent that hadn't seen the code. 0 false alarms on 30 normal files (lookalikes like `tokenizer=`, UUIDs, lockfile hashes, emoji, Hindi and Arabic text, placeholder keys).
- Clone guard: 37 of 40 hand-labelled repos correct with rules alone. With `--deep`, both reworded attacks were caught.
- Cursor, Codex and Gemini files: 30 of 30, after adding a rule for script-level attacks. 0 false alarms on 102 real config files from public GitHub repos.
- 0 false alarms on 271 real agent files from awesome-cursorrules, openai/codex, anthropics/claude-code and langfuse, after fixing one hit.
- Install gate: 40 of 40 commands correct. About 0.4 s per command, or about 1 s when a package needs a registry lookup.
- Speed: a normal commit takes under 1 second. A full scan of 2,000 files takes about 12 seconds.
