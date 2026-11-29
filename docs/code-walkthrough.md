# Code walkthrough (one page)

Everything lives in `ezco/`. Each file does one job. They share one idea: a check returns a list of **findings**, and each finding is `BLOCK` (stop) or `WARN` (tell, but allow).

## `cli.py` - the front door
- **What:** reads your command (`scan`, `install`, `clone`, `guard`...) and calls the right file.
- **Key functions:** `main()` reads the arguments with `argparse`. `scan()` walks a folder and runs every check on every file. `staged()` does the same for just what you are committing.
- **Why:** one place for commands keeps the other files simple. They only check things; they never print menus.

## `__main__.py` - two lines
- Lets you run `python -m ezco`. Needed on machines (like this one) where Windows blocks `ezco.exe`.

## `packages.py` - fake and typo packages
- **What:** finds packages in `requirements.txt`, `pyproject.toml`, `package.json`, then asks PyPI or npm if each one is real.
- **Key functions:** `check_one()` looks up one package. `lookalike()` compares the name to the top 5,000 popular ones with `edit_distance()` (how many letters you must change). `assess()` turns that into BLOCK or WARN. `allowed()` reads your `~/.ezco-allow` list, and names on it skip the check.
- **Why:** popular names are skipped instantly (no network), so commits stay fast. If the registry can't be reached, it only WARNs, so a bad network never stops your work. Inside the install gate, `STRICT_NEW` is switched on, so a brand-new package with almost no downloads is a BLOCK there, not just a WARN.

## `leaks.py` - leaked secrets
- **What:** regex patterns for known key formats (AWS, GitHub, OpenAI...), passwords in database URLs, and random-looking strings.
- **Key functions:** `scan_lines()` checks each line. `looks_random()` measures how mixed the characters are, so `password = "hello"` is ignored but a real key is not. `mask()` hides the secret in the report. `redact()` removes secrets before deep mode sends anything.
- **Why:** patterns are fast and work offline. Each key type links to its revoke page in `data/revoke_guide.json`.

## `mcp_check.py` - poisoned agent files and MCP tools
- **What:** looks for hidden Unicode and prompt-injection phrases ("ignore previous instructions") in agent files like `CLAUDE.md`, and risky MCP server configs.
- **Key functions:** `scan_lines()` runs the text rules. `codes()` decodes invisible "tag" characters back into readable text. `check_servers()` checks MCP configs (unpinned packages, `curl | sh`).
- **Why:** agent files are read by the AI, not by you, so hidden text there is a real attack. Rules are keyword-based so they are fast and explainable.

## `hook.py` - talking to git
- **What:** everything that touches git: which files are staged, which lines were added, and installing the pre-commit hook.
- **Key functions:** `added_lines()` reads `git diff --cached` so only new lines are checked. `install()` writes the hook, keeping an existing one as `pre-commit.old`.
- **Why:** git is forced to UTF-8, because Windows' default encoding would mangle hidden characters and the check would miss them.

## `gate.py` - the install gate
- **What:** a hook Claude Code, Codex or Gemini CLI runs before every shell command. If it's an install of a fake package, it answers "deny" with a reason.
- **Key functions:** `parse_install()` spots install commands (`pip install`, `npm i`, `npx`...) and pulls out the package names. `agent_hook()` reads the agent's JSON, checks the packages with `packages.py`, and prints the deny JSON. `install_agent()` adds the hook to the agent's settings file.
- **Why:** a bad package runs code the moment it installs, so commit time is too late. JSON "deny" works in every shell; exit codes didn't (PowerShell changed 2 into 1).

## `clone.py` - the clone guard
- **What:** after `git clone`, checks every agent file and renames dangerous ones to `.quarantined`.
- **Key functions:** `guard()` finds agent files with `agent_files()`, checks each, and renames the BLOCK ones. `hook_commands()` digs out commands from settings files. `dangerous()` and `hook_danger()` flag commands that upload data or run downloaded code.
- **Why:** an agent loads `CLAUDE.md` the moment it opens a folder and nothing can stop that, so the check must run first. A rename is safe: nothing is deleted, and you can rename it back.

## `deep.py` - optional LLM review
- **What:** sends redacted code to Groq and asks an LLM for attacks the rules missed.
- **Key functions:** `review()` builds the request and reads the answer. `key_from_env_file()` reads `GROQ_API_KEY` from `.env`.
- **Why:** an LLM can be tricked by the very text it reads, so it can only **add** warnings, never cancel a rule. Secrets are removed first.

## `data/` - bundled lists
- Top 5,000 PyPI and npm names, and the revoke guide. Bundled as JSON so no extra downloads are needed.
