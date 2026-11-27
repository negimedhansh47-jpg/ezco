# AI tools, libraries, APIs and data used

| Tool / library / API | Type | What it was used for |
|---|---|---|
| Claude Code (Anthropic, Claude Opus 5.5) | AI coding assistant | Idea research, planning, writing code and tests with Medhansh |
| Claude Sonnet and Claude Haiku (Anthropic), run as Claude Code sub-agents | AI testing assistant | Writing independent labelled test sets (commits, cloned repos, install commands), acting as a first-time user to stress-test setup, and reading competitors' docs for the comparison table |
| Groq API (LLM, default model `openai/gpt-oss-120b`) | AI API | Optional `--deep` mode: second-opinion review of redacted code |
| Python standard library (`urllib`, `difflib`, `concurrent.futures`, `unittest`) | Built-in | HTTP calls, lookalike-name matching, parallel lookups, tests |
| PyPI JSON API (`pypi.org/pypi/<name>/json`) | Public API | Checking whether a Python package exists and when it was first released |
| pypistats.org API | Public API | Recent download counts for Python packages |
| npm registry (`registry.npmjs.org`) | Public API | Checking whether an npm package exists and when it was created |
| npm downloads API (`api.npmjs.org`) | Public API | Weekly download counts for npm packages |
| top-pypi-packages (hugovk) | Public dataset | Top 5,000 PyPI names: skip known-safe packages, spot typo names |
| npm-high-impact (wooorm, v1.13.0, via jsDelivr) | Public dataset | Top 5,000 npm names by downloads: same use for npm |
