# Agent harness formats (research, Nov 27, 2026)

Read from each tool's official docs. "Unverified" = the docs don't say, so ezco doesn't rely on it.

## Claude Code — https://code.claude.com/docs/en/hooks
- Hooks: `.claude/settings.json` / `settings.local.json`, `hooks.<Event>[{matcher, hooks:[{type:"command", command}]}]`.
- Before a shell command: `PreToolUse`, matcher `Bash` (and `PowerShell` on Windows). Command at `tool_input.command`.
- Deny: exit 2 + stderr, or exit 0 + `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "..."}}`.
- Windows shell: Git Bash, or PowerShell when Git Bash isn't installed.
- Instruction file: `CLAUDE.md`. MCP: `.mcp.json`.

## Cursor — https://cursor.com/docs/agent/hooks, /docs/context/mcp, /docs/context/rules
- Hooks: `.cursor/hooks.json` = `{"version": 1, "hooks": {"<event>": [{"command": "..."}]}}`. Project hooks run in trusted workspaces.
- Events that run on their own include `sessionStart`, `afterFileEdit`, `stop`, `beforeShellExecution`.
- `beforeShellExecution` stdin: top-level `command`. Output: `{"permission": "allow"|"deny"|"ask", "user_message", "agent_message"}`. "Invalid JSON or a response that doesn't match the hook's schema blocks the action."
- **Unverified:** what empty stdout does, and whether `"allow"` skips the user's normal approval. **So ezco has no Cursor install gate:** answering "allow" could auto-approve every command.
- Windows: the desktop app runs hooks through PowerShell.
- MCP: `.cursor/mcp.json` (`mcpServers`). Rules: `.cursor/rules/*.mdc`, `AGENTS.md`.

## OpenAI Codex CLI — https://learn.chatgpt.com/docs/hooks, /docs/config-file/config-reference, /docs/extend/mcp, /docs/agent-configuration/agents-md
- Project config `.codex/config.toml` and hooks `.codex/hooks.json` load only in trusted projects; "Non-managed hooks must be reviewed and trusted before they run."
- `hooks.json` = `{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "..."}]}]}}` (same shape as Claude Code). Inline `[hooks]` in config.toml also works. `commandWindows` overrides the command on Windows.
- Command at `tool_input.command`. Deny: exit 2 + stderr, or `hookSpecificOutput.permissionDecision: "deny"`. "Exit `0` with no output is treated as success."
- MCP: `[mcp_servers.<name>]` with `command`/`args` or `url`.
- Instruction files: `AGENTS.override.md`, then `AGENTS.md`, then `project_doc_fallback_filenames`.
- Windows shell (from source, inferred, not live-tested, 2026-11-28): `cmd.exe /C "<command>"` via COMSPEC (codex-rs/hooks/src/engine/command_runner.rs; read in that one file, not traced end to end). `commandWindows` replaces the whole command on Windows (discovery.rs).

## Gemini CLI — https://geminicli.com/docs/hooks/reference/, /docs/hooks/writing-hooks, /docs/cli/settings/, /docs/tools/mcp-server/
- `.gemini/settings.json` holds `mcpServers` and `hooks` (`hooks.<Event>[{matcher, hooks:[{type:"command", command}]}]`).
- Before a tool: `BeforeTool`, shell tool name `run_shell_command`. Stdin has `tool_name` and `tool_input`.
- Deny: exit 0 + `{"decision": "deny", "reason": "..."}`, or exit 2 + stderr. The docs' examples print `{}` to allow.
- Instruction file: `GEMINI.md` (configurable with `context.fileName`).
- **Unverified in the docs:** the key holding the shell command inside `tool_input` (tested live instead: see README). Windows shell (from source, 2026-11-28): PowerShell, `-NoProfile -NonInteractive -Command`, pwsh.exe if installed, else powershell.exe, never cmd (packages/core/src/utils/shell-utils.ts, hooks/hookRunner.ts).
