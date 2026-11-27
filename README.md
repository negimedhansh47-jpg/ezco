# commit-warden (working name)

A security guard for commits written by AI coding agents. It runs before every `git commit` and **blocks the commit** if it finds:

- **Fake or suspicious packages.** AI tools invent package names that don't exist (about 1 in 5 in one study of 576,000 code samples). Attackers register those names ("slopsquatting"). Blocks packages that don't exist and typos of popular packages that almost nobody uses. Checks `requirements.txt`, `pyproject.toml`, `package.json` and packages launched by MCP configs.
- **Leaked secrets.** API keys (AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, Groq), private keys, passwords inside database URLs, and random-looking hard-coded secrets, with the exact link and steps to revoke each one. Secrets are masked in the report. Also warns when a `.env` file is committed.
- **Poisoned MCP tools and agent files.** Hidden Unicode characters, prompt-injection phrases in MCP tool code, `AGENTS.md`, `CLAUDE.md`, `.cursorrules` and Cursor `.mdc` rules, and risky MCP server configs (unpinned packages, `curl | sh`, plain-http servers). It scans files in your repo; it does not connect to live MCP servers.
- **`--deep` mode (optional).** An LLM (Groq) second pass for attacks the rules can't see. Secrets are redacted before anything is sent, and the LLM can only add warnings, never cancel a rule.

## Install

```
pip install git+https://github.com/negimedhansh47-jpg/commit-warden
cd your-project
warden install
```

That's it. Every `git commit` in that repo is now checked. Only the lines and packages the commit **adds** are checked, so it stays fast. Needs Python 3.11+.

If `warden` isn't found (or Windows blocks `warden.exe`), use `python -m commit_warden` instead: `python -m commit_warden install`. If you already have a pre-commit hook, `warden install --force` keeps it as `pre-commit.old` and runs it first.

## Use

| Command | What it does |
|---|---|
| `warden install` | Turn on the check for every commit in this repo |
| `warden scan` | Scan the whole folder now (or `warden scan file.py folder/`) |
| `warden scan --deep` | Same, plus the LLM review (needs `GROQ_API_KEY`) |
| `warden install --agent` | Also stop Claude Code from **installing** a fake package (see below) |
| `warden uninstall` | Turn it off |

**Why `--agent` matters:** a malicious package can run code the moment it is installed, so catching it at commit time is too late. `--agent` adds a hook to this project's `.claude/settings.json`. Before Claude Code runs `pip install`, `npm i`, `uv add`, `npx` and similar, the packages are checked; a fake or typo package cancels the command and the agent is told why, so it picks the real package instead.

**False alarm? Three ways out:**

| Way | Works in | Example |
|---|---|---|
| `warden:ignore` anywhere on the line | any file with comments (`.py`, `.js`, `.env`, `.yaml`, `requirements.txt`, Markdown via `<!-- warden:ignore -->`) | `KEY = load()  # warden:ignore` |
| `.wardenignore` file in the repo root | any file, incl. JSON (no comments allowed there) | `demo/` or `*.min.js` |
| skip once | the whole commit | `git commit --no-verify` |

- **Deep mode on a commit:** set `WARDEN_DEEP=1` (PowerShell: `$env:WARDEN_DEEP=1`) before `git commit`. Get a free key at console.groq.com/keys and set `GROQ_API_KEY`, or put `GROQ_API_KEY=...` in a `.env` file in the repo folder (keep `.env` in `.gitignore`). A real environment variable wins over `.env`.

`BLOCK` stops the commit. `WARN` is printed but lets it through.

## Try the demo

```
python -m commit_warden scan demo
```

`demo/` has planted problems: a fake package, a typo package, leaked keys, a poisoned MCP tool and a risky `.mcp.json`. None of the keys are real.

## Run tests

```
python -m unittest discover -s tests
```

## Limits (honest list)

- Secret detection uses patterns. Unusual secret formats are missed, and deep-mode redaction only hides what the patterns catch.
- Injection phrases are English keyword rules; clever rewording gets past them (that's what `--deep` is for). A single phrase only blocks in agent files and MCP tool code; elsewhere (e.g. docs that quote an attack) it warns.
- If PyPI/npm can't be reached, unknown packages get a WARN, not a BLOCK, so a network hiccup never stops your work.
- Deep mode has only been tested offline (with a fake LLM). Its default model ID is unverified; override with `WARDEN_MODEL`.

## Test results (Nov 27, 2026)

- **Accuracy:** 99 of 107 hand-labelled cases correct, written by a separate AI agent that hadn't seen the code. **0 false alarms** on 30 normal files (lookalikes like `tokenizer=`, UUIDs, lockfile hashes, emoji, Hindi/Arabic text, placeholder keys).
- **Speed:** a normal commit takes under 1 second. The first commit of a 40-package npm app is instant (popular packages are known-safe). A full scan of 2,000 files takes about 12 seconds. A 1 MB single-line file takes under 1 second.

See `AI_USAGE.md` for every tool, API and dataset used.
