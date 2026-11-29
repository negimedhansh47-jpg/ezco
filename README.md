# ezco

Website: https://negimedhansh47-jpg.github.io/ezco/

ezco checks what AI coding agents do in your repo, at three points:

- **When you clone a repo.** `ezco clone` checks the repo's agent files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, hook configs and more) and renames the dangerous ones before any agent can read them.
- **When the agent installs a package.** A hook in Claude Code, Codex or Gemini CLI stops `pip install` or `npm i` if the package doesn't exist, looks like a typo of a popular one, or is brand new with almost no downloads.
- **When you commit.** A git pre-commit hook blocks fake packages, leaked keys, and poisoned MCP tools or agent files.

Why these three: AI tools invent package names that don't exist (about 1 in 5 in one study of 576,000 code samples), and attackers register those names. A repo can hide instructions for your agent in its agent files. And agents paste API keys into code.

ezco is a guardrail, not a wall. It catches an agent's mistakes and the easy one-flag escape (`git commit --no-verify`). An agent that is set on getting around it can still do it. These were checked on 0.2.1 and 0.2.2 and none of them are caught:
- `git -c core.hooksPath=... commit`
- deleting the hook
- a git alias that commits
- running a script that installs something, if the script is already on disk or the agent wrote it with its file-editing tool

A script written by a heredoc in the same command (`cat > i.sh <<EOF` then `bash i.sh`) is caught.

## Install

```
pip install ezco
cd your-project
ezco install
```

Every `git commit` in that repo is now checked. Only what the commit adds is checked, so it stays fast. You need Python 3.11 or newer. The current version is 0.2.4; see [CHANGELOG.md](CHANGELOG.md) for what changed in each one.

If `ezco` isn't found, or Windows blocks `ezco.exe`, use `python -m ezco` instead (`python -m ezco install`).

**If you already have a pre-commit hook:**
- `ezco install` won't touch it. `ezco install --force` keeps it as `pre-commit.old` and runs it first, and `ezco uninstall` puts it back. A husky-style `core.hooksPath` folder works too.
- With the pre-commit framework (tested with 4.7.0 on Windows), run `pre-commit install` first, then `ezco install --force`. The other order broke every commit on my machine, because pre-commit runs the old hook with `/bin/sh` and I have no `sh`.

## Commands

| Command | What it does |
|---|---|
| `ezco install` | Check every commit in this repo |
| `ezco install --agent [claude\|codex\|gemini\|all]` | Also check the agent's package installs before they run (default: `claude`) |
| `ezco scan` | Scan the whole folder now (or `ezco scan file.py folder/`) |
| `ezco scan --deep` | Same, plus an LLM review (needs `GROQ_API_KEY`) |
| `ezco clone <url> [folder]` | Clone a repo and quarantine dangerous agent files |
| `ezco guard [folder]` | Check a folder's agent files before you open an agent there |
| `ezco uninstall` | Remove the commit hook, the post-merge hook and the agent gate |

`BLOCK` stops the commit or install. `WARN` is printed and lets it through.

## The install gate (`--agent`)

A bad package can run code the moment it's installed, so catching it at commit time is too late. `ezco install --agent` adds a hook to the agent's project settings (`.claude/settings.json`, `.codex/hooks.json` or `.gemini/settings.json`). Before the agent runs `pip install`, `npm i`, `uv add`, `npx` and similar commands, ezco looks the packages up. If one is bad, the command is denied and the agent is told why, so it can pick the real name or ask you.

It denies:
- packages that don't exist on PyPI or npm
- typos of popular packages that almost nobody uses
- packages first published less than 30 days ago, with under 500 downloads last week or no download record yet (that's what an attacker's copy of an invented name looks like)
- `git commit --no-verify` or `-n` run by the agent, since that would skip the commit hook. If you want to skip the hook, run that commit yourself.

**The brand-new rule is strict, on purpose.** Most packages it denies are real. When I ran it on the 20 newest packages on PyPI, it denied all 20, and most of those are probably normal projects. About 20 of 31 real PyPI packages aged 1 to 29 days had under 500 downloads a week when I measured. So expect it to stop your own new package or a small library released last week. Older packages are fine: 0 of 199 sampled PyPI packages ranked 5,001 to 15,000 were denied, and 1 of 250 sampled npm packages outside the top 5,000.

**Your allow list.** To let a package through, put its name in `.ezco-allow` in your home folder (`~/.ezco-allow`, on Windows `C:\Users\<you>\.ezco-allow`), one name per line, with `#` for comments. Those names skip every package check, at install time, at commit time and in `scan`. The file lives in your home folder and not in the repo, because a cloned repo could ship its own list naming the package it wants your agent to install. The deny message doesn't mention the file, but an agent with file access could still edit it. I tested the allow list by sending hook input straight to the gate, not inside a live agent.

**Other details:**
- `pip install -r file` reads that file, and a bare `npm install` (or pnpm, yarn, bun) reads `package.json`. Only names added since the file's last commit are checked.
- **Known hole in `-r` files:** a requirements file with `--index-url` or `--extra-index-url` is skipped, since its packages may come from a private index. So is any line with `# ezco:ignore`. An agent could add `fakepkg  # ezco:ignore` to `requirements.txt` and then run `pip install -r requirements.txt`. Not fixed yet.
- If the registry can't be reached, or is too slow (5 s per network wait), the install is allowed. Add `--fail-closed` (`ezco install --agent --fail-closed`) to deny anything it couldn't check.
- The hook answers with each tool's documented JSON "deny", so it works whichever shell runs it (PowerShell, sh, bash, `cmd.exe`).
- ezco must be pip-installed, because the hook runs `python -m ezco`. Codex asks you to trust a new hook before it runs it.

## Which agents are covered

| | Claude Code | Codex CLI | Gemini CLI | Cursor | Other agents |
|---|---|---|---|---|---|
| Commit hook | Yes | Yes | Yes | Yes, unless it uses `--no-verify` | Yes, if it commits with git |
| Clone guard: instruction files | `CLAUDE.md` | `AGENTS.md`, `AGENTS.override.md` | `GEMINI.md` | `.cursor/rules/*.mdc`, `.cursorrules`, `AGENTS.md` | Windsurf, Cline, Copilot files |
| Clone guard: hooks and MCP servers | `.claude/settings.json`, `.mcp.json` | `.codex/hooks.json`, `.codex/config.toml` | `.gemini/settings.json` | `.cursor/hooks.json`, `.cursor/mcp.json` | `.vscode/mcp.json` |
| Install gate | Yes, tested live | Experimental: built from the docs, never run live | Yes, tested live once | No | No |

- **No Cursor gate, on purpose.** Cursor's docs don't say whether a hook that answers "allow" also skips your normal approval prompt. If it does, the gate would make Cursor auto-run every clean command, which is less safe than no gate. The clone guard still checks Cursor's files.
- **Live tests (Windows, Nov 27 and 29, 2026):**
  - In Claude Code, a fake package, a package published that same day and `git commit --no-verify` were denied, with the reason shown to Claude. `pip install requests` and `pip install -U ezco` ran normally.
  - In Gemini CLI 0.58, a fake package and `--no-verify` were denied, and `requests` was allowed.
  - On the PyPI release of 0.2.4 in a fresh install, a fake package and a same-day package were denied, and `requests` and `pip install -U ezco` were allowed. That was tested by sending hook input to the gate, not inside an agent.
- **If the hook itself crashes** (tested Nov 29 on Windows): Claude Code blocks the command on a machine without Git Bash. With Git Bash it may let the command run; I didn't test that. Gemini CLI runs the command, with a warning. Codex is untested.
- **Try it in Codex or Gemini:** in a throwaway git repo, run `ezco install --agent codex` (or `gemini`) and start the agent there. Ask it to run `pip install reqeusts-toolbeltz`: it should be denied. `pip install requests` should run. Please open an issue with what happened.
- Hook formats and where they come from: [docs/research-harnesses.md](docs/research-harnesses.md).

## Clone guard

```
ezco clone https://github.com/someone/repo
```

A repo you clone can attack you, not just your commits:
- Its `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, Cursor `.mdc` rules or `copilot-instructions.md` can hide instructions for your agent, in invisible Unicode or plain text ("ignore previous instructions...").
- Its `.mcp.json` can launch a server.
- Its `.claude/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.codex/config.toml` or `.gemini/settings.json` can hold a hook that runs a command on your machine.

`ezco clone` runs `git clone`, then checks all of those files. If a hook runs a script from the repo (`bash .cursor/hooks/setup.sh`), the script is checked too. Any file with a BLOCK finding is renamed to `<name>.quarantined`, so no agent loads it. The report says what it found and how to rename the file back. Hidden Unicode "tag" characters are decoded so you can read the smuggled message.

- Already cloned? `ezco guard path/to/repo` runs the same check. Add `--no-quarantine` to only report.
- Rules are stricter here than at commit time, because a stranger wrote these files:
  - any sign of prompt injection in an agent file quarantines it
  - so does a hook that uploads data (`curl -d`), runs encoded code (`-EncodedCommand`, `base64 -d | sh`) or runs something it downloaded
  - other hook commands only warn

  The downside: a `CLAUDE.md` that quotes an attack as an example gets quarantined too. Read it and rename it back.
- `ezco:ignore` marks and `.ezcoignore` in a cloned repo are ignored, because the repo's author wrote them.
- A key someone else leaked in their agent file is only a warning. It can't attack you.
- `--deep` sends the agent files, with secrets redacted, to an LLM on Groq. It catches reworded attacks with no trigger phrase, and here an LLM hit does quarantine the file. The LLM can only add findings, never remove the rules' findings.
- `ezco install` also adds a `post-merge` hook that re-checks agent files after every `git pull` (warnings only). `git pull --rebase` doesn't run post-merge hooks.
- Exit codes: `0` clean or warnings only, `1` something was quarantined (or found, with `--no-quarantine`), `2` the folder doesn't exist. If the clone itself fails, `ezco clone` returns git's exit code.

**The catch:** Claude Code reads `CLAUDE.md` as soon as it starts in a folder, and no hook can stop that. So the check has to run before you open an agent there, through `ezco clone` or `ezco guard`. A plain `git clone` isn't protected. Claude Code asks you to trust a new folder first; that's your last chance to run `ezco guard`.

**Demo** (in a clone of this repo, since `demo/` isn't in the pip package): `python demo/make_trap_repo.py trap` builds a booby-trapped repo, with hidden Unicode and an injection line in `CLAUDE.md` and a `.claude/settings.json` hook that runs `curl ... | sh`. Then run `ezco clone trap victim`. The payload points at `example.invalid`, which can never resolve.

## What the commit hook checks

- **Fake or suspicious packages** in `requirements.txt`, `pyproject.toml`, `package.json` and packages started by MCP configs. It blocks names that don't exist and typos of popular packages that almost nobody uses.
- **Leaked secrets:**
  - API keys for AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, Groq, npm, PyPI, Hugging Face and GitLab, plus Slack webhooks
  - private keys
  - passwords inside database URLs
  - random-looking hard-coded secrets
  - keys split with `+` or hidden in base64

  Each finding comes with the link and steps to revoke that key, and secrets are masked in the report. It also warns when a `.env` file is committed.
- **Poisoned MCP tools and agent files:** hidden Unicode characters, prompt-injection phrases in MCP tool code and agent files, and risky MCP server configs (unpinned packages, `curl | sh`, plain-http servers). It reads the files in your repo; it doesn't connect to live MCP servers.
- **`--deep` (optional):** sends the added lines to an LLM on Groq, a third-party API, to look for attacks the rules can't see. Secrets the patterns catch are replaced with `[REDACTED]` first; anything they miss is sent as is. The LLM can only add warnings. It's off unless you pass `--deep` or set `EZCO_DEEP=1` (PowerShell: `$env:EZCO_DEEP=1`). Get a free key at console.groq.com/keys and set `GROQ_API_KEY`, or put it in a `.env` file in the repo folder (keep `.env` in `.gitignore`).

**False alarm?**

| Way | Works for | Example |
|---|---|---|
| `ezco:ignore` on the line | any file with comments (`.py`, `.js`, `.env`, `.yaml`, `requirements.txt`, Markdown via `<!-- ezco:ignore -->`) | `KEY = load()  # ezco:ignore` |
| `.ezcoignore` in the repo root | file paths, including JSON files | `demo/` or `*.min.js` |
| `~/.ezco-allow` in your home folder | package names you trust | `my-new-package` |
| skip once | the whole commit | `git commit --no-verify` (yourself, not the agent) |

## Try the demo

```
python -m ezco scan demo
```

Run it in a clone of this repo. `demo/` has planted problems: a fake package, a typo package, leaked keys, a poisoned MCP tool and a risky `.mcp.json`. None of the keys are real.

## Run the tests

```
python -m unittest discover -s tests
python tests/corpus/score.py
```

The second one scores the hand-labelled test sets. The cases are stored as JSON, not as real files, so no agent working on this repo loads the poisoned ones.

## How it compares

From each tool's own README, read Nov 27, 2026. "Not stated" means their docs don't say. It doesn't mean the tool can't do it. slopgate-cli's npm page blocked automated reading, so that column comes from Socket.dev's copy of its README and isn't verified.

| Feature | ezco | [slopscan](https://github.com/DARusrus/slopscan) | [depfence](https://github.com/ericrihm/depfence) | [gitleaks](https://github.com/gitleaks/gitleaks) | slopgate-cli (unverified) | [What's Inherited](https://github.com/stcmain/whats-inherited-mcp) |
|---|---|---|---|---|---|---|
| Fake (AI-invented) packages | Yes: PyPI + npm, live registry | Yes, live registry check is opt-in | Yes, 14 ecosystems, from curated lists | No | Yes, npm only | No |
| Typos of popular packages | Yes | Not stated | Yes | No | Yes | No |
| Leaked secrets | Yes | Yes | Yes | Yes (the most mature here) | No | No (reads env var names only) |
| Exact revoke steps per key | Yes | Not stated | Not stated | Not stated | No | No |
| Prompt injection / hidden Unicode in agent files | Yes | Partly (in source code) | Yes (zero-width, MCP tool text) | No | No | Lists the files, doesn't judge them |
| MCP config check | Yes | Secrets only | Yes | No | No | Lists servers only |
| Pre-commit hook | Yes | Yes | Yes | Yes | No | No |
| Stops an agent's install before it runs | Yes: Claude Code (live-tested), Codex, Gemini CLI | Not stated | Listed as an integration, no details | No | Yes, Claude Code + Codex, npm only, macOS/Linux builds | No |
| Checks `.claude/settings.json` hook commands | Yes | Secrets only | Partly (SessionStart hook injection) | No | No | Yes, lists them |
| Quarantines a cloned repo's agent files before an agent opens them | **Yes** (`ezco clone`) | Not stated | Not stated | No | No | No: "Nothing is edited, quarantined or scored" |
| Optional LLM review | Yes, Groq, secrets redacted, can only add warnings | Yes, Gemini | No | No | No | No |

Going by their docs, ezco is the only one that quarantines a cloned repo's agent files before an agent loads them, and the only one that gives revoke steps for each key. Others are stronger elsewhere:
- depfence covers far more ecosystems (Cargo, Go, Maven...) and makes SBOMs.
- gitleaks has much deeper secret rules and scans git history.
- What's Inherited gives a fuller list of what a repo hands an agent.

## Limits

- Secrets are found with patterns. Unusual formats get missed, and `--deep` redaction only hides what the patterns catch.
- Injection phrases are English keyword rules, so clever rewording gets past them. That's what `--deep` is for. One phrase only blocks in agent files and MCP tool code; in other files, like docs that quote an attack, it warns.
- If PyPI or npm can't be reached, unknown packages get a warning at commit time, not a block, so a network hiccup doesn't stop your work.
- The clone guard reads only the agent files listed above, plus `CLAUDE.local.md`, `.claude/agents`, `.claude/commands`, `.claude/skills` and Copilot `*.instructions.md`. It doesn't read `statusLine` commands, normal code, READMEs, docs or code comments, even though an agent may read them. I checked: an injection line in `README.md`, `CONTRIBUTING.md`, `docs/setup.md` and a `.py` comment wasn't flagged. The same line in `CLAUDE.md` was.
- It follows hook commands into scripts inside the repo, but not Windows-style `.\script.ps1` paths.
- In Claude Code, the install gate doesn't run if Python is installed in a folder with a space in its name (`C:\Program Files\...`) and Claude Code uses PowerShell. A per-user Python install has no space.
- Deep mode is tested offline with a fake LLM and was run live on Groq once, with `openai/gpt-oss-120b`. Change the model with `EZCO_MODEL`.
- More limits from the stress test: [docs/stress-test-report.md](docs/stress-test-report.md).

## Test results (0.2.4)

- 150 automated tests, run on Linux, macOS and Windows with Python 3.11 to 3.13.
- Clone guard: 44 of 47 hand-labelled repos right. It misses two attacks reworded with no trigger phrase, and has one false alarm: a `CLAUDE.md` security note that quotes an attack.
- Cursor, Codex and Gemini config files: 44 of 44.
- Install gate: 120 of 120 commands right when the registries answer in time. On a slow network, a lookup that times out is allowed, and I've seen 117 to 120.
- On 500 real agent files from 7 public repos, 2 were quarantined. Both are security guides that quote an attack.
- The original test sets (70 repo and config cases, 40 install commands) were written by a separate AI agent that hadn't seen the code. Cases added later were written by the sessions that fixed them.

Older numbers are in [CHANGELOG.md](CHANGELOG.md). Every AI tool, API and dataset used is in [AI_USAGE.md](AI_USAGE.md).

## When this was built

This was built for GenHacks 2026, which opened on Nov 1, 2026. Everything is dated after that:
- **First commit:** Nov 27, 2026, 10:48 IST (`7c41056`). Run `git log --reverse` to see it.
- **GitHub repo created:** Nov 27, 2026, 07:58 UTC (13:28 IST). GitHub records this on its own servers. Check it at `https://api.github.com/repos/negimedhansh47-jpg/ezco` (`created_at`).
- **First PyPI release:** 0.1.0 on Nov 28, 2026, 11:13 UTC (16:43 IST), also recorded by PyPI: https://pypi.org/project/ezco/#history

## Maintainers: publishing to PyPI

Releases use PyPI Trusted Publishing (`.github/workflows/release.yml`). No API token is stored anywhere. It runs only when a `v*` tag is pushed.

1. Create an account at pypi.org/account/register and turn on 2FA (PyPI requires it).
2. Go to pypi.org/manage/account/publishing and add a **pending publisher**: PyPI project name `ezco`, owner `negimedhansh47-jpg`, repository `ezco`, workflow `release.yml`, environment `pypi`.
3. On GitHub: repo Settings > Environments > New environment, name it `pypi`. (Optional: add yourself as a required reviewer, so each release waits for your click.)
4. Make sure `version` in `pyproject.toml` is the version you want, commit and push.
5. Tag and push the same version, e.g. `git tag v0.2.4` then `git push origin v0.2.4`.
6. Watch the Actions tab. When the `release` job is green, the package is on pypi.org/project/ezco.

A version number can be published only once. For a fix, bump `version` and push a new tag.

## License

MIT. See [LICENSE](LICENSE).
