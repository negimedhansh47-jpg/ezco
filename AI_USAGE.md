# AI tools, libraries, APIs and data used

| Tool / library / API | Type | What it was used for |
|---|---|---|
| Claude Code (Anthropic, Claude Opus 5.5) | AI coding assistant | Research, planning, and writing code, tests and docs with Medhansh |
| Claude Sonnet and Claude Haiku (Anthropic), run as Claude Code sub-agents | AI assistant | Writing independent labelled test sets (commits, cloned repos, install commands), acting as a first-time user to test setup, reading competitors' docs for the comparison table, a bug review of five modules (Sonnet, Nov 29) and a dead-code check (Haiku, Nov 29) |
| Groq API (LLM, default model `openai/gpt-oss-120b`) | AI API | Optional `--deep` mode: second-opinion review of redacted code. Only when `--deep` or `EZCO_DEEP=1` is used, the file contents (for a commit, the added lines) are sent to Groq, a third party, with pattern-matched secrets replaced by `[REDACTED]` |
| Python standard library (`urllib`, `difflib`, `concurrent.futures`, `unittest`, `tomllib`, `shlex`) | Built-in | HTTP calls, lookalike-name matching, parallel lookups, tests, reading Codex TOML configs, splitting hook commands |
| GitHub Actions (`actions/checkout`, `actions/setup-python`, `pypa/gh-action-pypi-publish`) | CI service | Running the tests and a package build on Linux, macOS and Windows; PyPI release workflow (Trusted Publishing) |
| `build`, `twine` (PyPA) | Packaging tools | Building the package and checking it is valid for PyPI (dev only, not a dependency) |
| `ruff`, `vulture` | Linters | Checking for unused and dead code (dev only, not a dependency) |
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
