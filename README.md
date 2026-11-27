# commit-warden (working name)

A security guard for commits written by AI coding agents. It runs before `git commit` and blocks the commit if it finds:

- **Fake or suspicious packages** - AI tools invent package names that don't exist (about 1 in 5 in one study of 576,000 code samples). Attackers register those names ("slopsquatting").
- **Leaked secrets** - API keys (AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, Groq), private keys and hard-coded passwords, with the exact link and steps to revoke each one. Secrets are masked in the report.
- **Poisoned MCP tools** *(coming)* - hidden instructions inside MCP tool descriptions.
- **`--deep` mode** *(coming)* - an LLM second pass for clever attacks. Secrets are redacted before anything is sent.

## Try it

```
python -m commit_warden scan demo/leaky_config.py demo/requirements.txt demo/package.json
```

Exit code `1` means "blocked". No dependencies beyond Python 3.10+.

## Run tests

```
python -m unittest discover -s tests
```

## How the package check works

For each dependency in `requirements.txt` or `package.json`:
1. Skip it if it is in the top 5,000 PyPI packages (known safe, saves time).
2. Ask PyPI or npm if it exists. If not: **BLOCK**, and suggest the real name if it looks like a typo.
3. Warn if it was first published under 30 days ago, had under 500 downloads last week, or has a name very close to a popular package.

See `AI_USAGE.md` for every tool, API and dataset used.
