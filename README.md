# commit-warden (working name)

A security guard for commits written by AI coding agents. It runs before every `git commit` and **blocks the commit** if it finds:

- **Fake or suspicious packages.** AI tools invent package names that don't exist (about 1 in 5 in one study of 576,000 code samples). Attackers register those names ("slopsquatting"). Checks `requirements.txt`, `package.json` and packages launched by MCP configs.
- **Leaked secrets.** API keys (AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, Groq), private keys and hard-coded passwords, with the exact link and steps to revoke each one. Secrets are masked in the report.
- **Poisoned MCP tools and agent files.** Hidden Unicode characters, prompt-injection phrases in tool descriptions / `AGENTS.md` / `.cursorrules`, and risky MCP server configs (unpinned packages, `curl | sh`, plain-http servers). It scans files in your repo; it does not connect to live MCP servers.
- **`--deep` mode (optional).** An LLM (Groq) second pass for attacks the rules can't see. Secrets are redacted before anything is sent, and the LLM can only add warnings, never cancel a rule.

## Install

```
pip install git+https://github.com/negimedhansh47-jpg/commit-warden
cd your-project
warden install
```

That's it. Every `git commit` in that repo is now checked. Only the lines and packages the commit **adds** are checked, so it stays fast.

## Use

| Command | What it does |
|---|---|
| `warden install` | Turn on the check for every commit in this repo |
| `warden scan` | Scan the whole folder now (or `warden scan file.py folder/`) |
| `warden scan --deep` | Same, plus the LLM review (needs `GROQ_API_KEY`) |
| `warden uninstall` | Turn it off |

- **False alarm on one line?** Add `# warden:ignore` to that line.
- **False alarm on a whole folder?** Add it to a `.wardenignore` file (one path or glob per line).
- **Need to commit anyway, once?** `git commit --no-verify`
- **Deep mode on a commit:** set `WARDEN_DEEP=1` (PowerShell: `$env:WARDEN_DEEP=1`) before `git commit`. Get a free key at console.groq.com/keys and set `GROQ_API_KEY`.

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
- Injection phrases are English keyword rules; clever rewording gets past them (that's what `--deep` is for).
- The typo-name check is PyPI-only for now.
- Deep mode has only been tested offline (with a fake LLM). Its default model ID is unverified; override with `WARDEN_MODEL`.

See `AI_USAGE.md` for every tool, API and dataset used.
