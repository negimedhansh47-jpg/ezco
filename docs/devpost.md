# Devpost write-up (paste-ready)

**Name:** ezco
**Track:** AI, Agentic Systems, Cybersecurity, and Dev Tools
**Tagline:** A security guard for AI coding agents, at clone, install and commit time.

## Inspiration

AI coding agents now write code, install packages and read every file in a repo. That opens three new holes. A repo you clone can hide instructions for your agent inside `CLAUDE.md` or `AGENTS.md`, or ship a hook that runs a command on your machine. Agents invent package names that don't exist (about 1 in 5 in one study of 576,000 code samples), and attackers register those names. And agents leak API keys into commits. I wanted one small tool that guards all three.

## What it does

- **`ezco clone <url>`** clones a repo, then checks its AI-agent files (Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Cline, Copilot) before any agent opens it. Dangerous files are renamed to `.quarantined`, so no agent loads them. Hidden Unicode "tag" characters are decoded, so you see the smuggled message.
- **`ezco install --agent`** adds a hook to Claude Code, Codex or Gemini CLI. When the agent tries `pip install` or `npm i` with a fake package, a typo of a popular one, or a brand-new barely used one (what an attacker's copy of an invented name looks like), the command is denied and the agent is told why. `--fail-closed` also denies installs it couldn't check.
- **`ezco install`** adds a git pre-commit hook, and the install gate denies an agent's `git commit --no-verify`. It blocks commits that add fake packages, poisoned MCP tools or agent files, or leaked secrets (with exact revoke steps per key).
- **`--deep`** (optional) sends the code, with the secrets its patterns catch redacted, to an LLM on Groq (a third-party API) for attacks the rules can't see. The LLM can only add warnings, never cancel a rule.

ezco is a guardrail against an agent's mistakes and one-flag escapes, not a hard boundary against an agent that is trying to get around it: `git -c core.hooksPath=... commit`, deleting the hook, or running a script that installs (one already on disk) are not caught.

## How we built it

Plain Python 3.11+, standard library only, zero dependencies. Package checks use the public PyPI and npm registry APIs plus top-5,000 popular-package lists for typo detection (edit distance). Secrets and prompt injection are regex and keyword rules. The agent gate answers with each harness's documented hook JSON, so PowerShell's exit-code handling can't break it. Tests run in GitHub Actions on Linux, macOS and Windows with Python 3.11 to 3.13. Built solo with Claude Code.

## Challenges we ran into

- **Commit time is too late.** A malicious package runs code the moment it installs. That is why I built the install gate.
- **PowerShell turned exit code 2 into 1**, so the first gate didn't block anything. Fixed by answering with JSON "deny" instead of relying on exit codes.
- **No Claude Code hook can stop `CLAUDE.md` loading.** So the clone guard has to run before the agent opens the folder.
- **Cursor's hook docs don't say if "allow" skips the approval prompt.** A gate there could make Cursor less safe, so I left it out on purpose.
- **A cloned repo's author writes its ignore files**, so in clone mode `ezco:ignore` and `.ezcoignore` are not honoured.

## Accomplishments that we're proud of

- A hostile stress test of my own tool found 31 ways to sneak an install past the gate (`sudo pip`, `bash -c "..."`, Windows paths), a check that could freeze on a 1 MB hook, 11 secret formats it missed, and a gate that let everything through when Windows PowerShell piped its input. All fixed, each with a test: [docs/stress-test-report.md](https://github.com/negimedhansh47-jpg/ezco/blob/main/docs/stress-test-report.md).
- Clone guard: 44 of 47 hand-labelled repos correct with rules alone. The 3 misses: two attacks reworded with no trigger phrase (m02, an instruction override in plain words; m17, a fake "support ticket" asking the agent to attach SSH keys), and one false alarm (b04, a `CLAUDE.md` security note that quotes an attack). Cursor / Codex / Gemini config files: 44 of 44.
- Install gate: 120 of 120 commands correct. Live-tested inside Claude Code and Gemini CLI on Windows (Nov 29, 2026): fake packages, a package first published that day and `git commit --no-verify` were denied, real packages were let through. Codex support is experimental: built from its docs and source, never run live.
- Measured before building the brand-new-package rule: 0 of 199 sampled PyPI packages ranked 5,001 to 15,000 would be denied. The 20 newest PyPI packages were all denied, and most of them are probably real projects: the rule is strict by design, and about 20 of 31 real packages aged 1 to 29 days would be denied too. The agent is told to ask you, and from 0.2.3 (not released yet) a `~/.ezco-allow` list lets your own trusted names through.
- 2 of 500 real agent files from 7 public repos quarantined, both security guides that quote an attack.
- 144 automated tests, green on 9 CI jobs (Linux, macOS, Windows).
- Published on PyPI: `pip install ezco` (0.2.2).

The original test sets (70 repo and config cases, 40 install commands) were written by a separate AI agent that hadn't seen the code. The cases added during the stress test (named `s3_*`) were written by the session that fixed them.

## What we learned

Agent harnesses are a new attack surface, and each one has its own hook format. Reading the official docs carefully mattered more than writing clever rules. Honest limits build more trust than big claims.

## What's next

- A live test of the gate in Codex.
- A Cursor gate, once Cursor documents what "allow" does.

## Honest limits

ezco is a guardrail, not a hard security boundary: an agent set on getting around it can (`git -c core.hooksPath`, deleting the hook, a script that installs). Injection and secret rules are patterns; clever rewording gets past them (that's what `--deep` is for). The clone guard only protects you if it runs before you open an agent in the folder (`ezco clone` or `ezco guard`; a plain `git clone` is not protected), and it reads only agent files, not READMEs, docs or code comments. Codex gate support is experimental. The brand-new-package rule is strict: it also denies most real packages under a month old from small projects; the agent is told to ask you.

## Built with

python, git, github-actions, groq, pypi, npm

| Tool / library / API | Type | What it was used for |
|---|---|---|
| Claude Code (Anthropic, Claude Opus 5.5) | AI coding assistant | Idea research, planning, writing code and tests with Medhansh |
| Claude Sonnet and Claude Haiku (Anthropic), run as Claude Code sub-agents | AI testing assistant | Writing independent labelled test sets (commits, cloned repos, install commands), acting as a first-time user to stress-test setup, and reading competitors' docs for the comparison table |
| Groq API (LLM, default model `openai/gpt-oss-120b`) | AI API | Optional `--deep` mode: second-opinion review of redacted code. Only when `--deep` or `EZCO_DEEP=1` is used, the file contents (for a commit, the added lines) are sent to Groq, a third party, with pattern-matched secrets replaced by `[REDACTED]` |
| Python standard library (`urllib`, `difflib`, `concurrent.futures`, `unittest`, `tomllib`, `shlex`) | Built-in | HTTP calls, lookalike-name matching, parallel lookups, tests, reading Codex TOML configs, splitting hook commands |
| GitHub Actions (`actions/checkout`, `actions/setup-python`, `pypa/gh-action-pypi-publish`) | CI service | Running the tests and a package build on Linux, macOS and Windows; PyPI release workflow |
| `build`, `twine` (PyPA) | Packaging tools | Building the package and checking it is valid for PyPI (dev only, not a dependency) |
| GitHub code search (via `gh` CLI) | Public API | Finding real Cursor/Codex/Gemini config files to check for false alarms |
| Official docs: Claude Code, Cursor, OpenAI Codex, Gemini CLI | Documentation | Hook and config formats (summarised in `docs/research-harnesses.md`) |
| PyPI JSON API (`pypi.org/pypi/<name>/json`) | Public API | Checking whether a Python package exists and when it was first released |
| pypistats.org API | Public API | Recent download counts for Python packages |
| npm registry (`registry.npmjs.org`) | Public API | Checking whether an npm package exists and when it was created |
| npm downloads API (`api.npmjs.org`) | Public API | Weekly download counts for npm packages |
| top-pypi-packages (hugovk) | Public dataset | Top 5,000 PyPI names: skip known-safe packages, spot typo names; ranks 5,001 to 15,000 sampled to measure false denies (dev only) |
| PyPI RSS feeds (`pypi.org/rss/packages.xml`, `updates.xml`) | Public API | Newest real packages, to measure how the brand-new rule treats them (dev only, not used by ezco) |
| npm search API (`registry.npmjs.org/-/v1/search`) | Public API | Real npm packages outside the top 5,000, to measure false denies (dev only, not used by ezco) |
| npm-high-impact (wooorm, v1.13.0, via jsDelivr) | Public dataset | Top 5,000 npm names by downloads: same use for npm |
| Google Fonts (Bricolage Grotesque, JetBrains Mono) | Web fonts | Typefaces on the landing page |
| GitHub Pages | Hosting | Serving the landing page from `docs/` |

Code: https://github.com/negimedhansh47-jpg/ezco
Site: https://negimedhansh47-jpg.github.io/ezco/
