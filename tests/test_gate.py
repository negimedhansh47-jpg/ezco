import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ezco import gate


class ParseInstall(unittest.TestCase):
    def test_commands(self):
        cases = {
            "pip install requests flask==3.0 'numpy>=1'": [("requests", "pypi"), ("flask", "pypi"), ("numpy", "pypi")],
            "python -m pip install -r requirements.txt fakepkg": [("fakepkg", "pypi")],
            "uv add httpx": [("httpx", "pypi")],
            "npm i -D @types/node lodash@4": [("@types/node", "npm"), ("lodash", "npm")],
            "cd app && npm install reqeusts && npm test": [("reqeusts", "npm")],
            "npx create-thing@latest my-app --yes": [("create-thing", "npm")],
            "uvx ruff check .": [("ruff", "pypi")],
            "pip install ./local git+https://x.com/a.git pkg.whl": [],
            "npm install user/repo": [],
            "npm install": [],
            "ls -la; echo pip install": [],
        }
        for command, expected in cases.items():
            self.assertEqual(gate.parse_install(command), expected, command)


class AgentHook(unittest.TestCase):
    BLOCK = [{"severity": "BLOCK", "where": "pypi package 'reqeusts'", "reason": "does not exist"}]

    def run_hook(self, command, findings, harness="claude"):
        stdin = io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}))
        with mock.patch.object(gate.packages, "check_packages", return_value=findings), \
                mock.patch("sys.stderr", new=io.StringIO()), mock.patch("sys.stdout", new=io.StringIO()) as out:
            code = gate.agent_hook(stdin, harness)
        return code, out.getvalue()

    def test_block_answers_deny_json_with_reason(self):
        for harness in ("claude", "codex"):
            code, out = self.run_hook("pip install reqeusts", self.BLOCK, harness)
            decision = json.loads(out)["hookSpecificOutput"]
            self.assertEqual((code, decision["permissionDecision"]), (0, "deny"))
            self.assertIn("reqeusts", decision["permissionDecisionReason"])
        code, out = self.run_hook("pip install reqeusts", self.BLOCK, "gemini")
        self.assertEqual(json.loads(out)["decision"], "deny")

    def test_warn_allows(self):
        code, out = self.run_hook("pip install newpkg", [{"severity": "WARN", "where": "x", "reason": "new"}])
        self.assertEqual((code, out), (0, ""))
        self.assertEqual(self.run_hook("ls", [], "gemini")[1].strip(), "{}")  # Gemini wants JSON even to allow

    def test_bad_input_never_blocks(self):
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(gate.agent_hook(io.StringIO("not json"), "gemini"), 0)
        self.assertEqual(out.getvalue().strip(), "{}")


class InstallAgent(unittest.TestCase):
    def test_merges_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".claude" / "settings.json"
            path.parent.mkdir()
            path.write_text(json.dumps({"permissions": {"allow": ["Read"]}}), encoding="utf-8")
            gate.install_agent(path)
            gate.install_agent(path)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["permissions"], {"allow": ["Read"]})
            self.assertEqual(len(data["hooks"]["PreToolUse"]), 1)
            self.assertEqual(data["hooks"]["PreToolUse"][0]["matcher"], "Bash|PowerShell")
            self.assertNotIn("\\", data["hooks"]["PreToolUse"][0]["hooks"][0]["command"])

    def test_codex_and_gemini_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            codex, gemini = Path(tmp, "hooks.json"), Path(tmp, "settings.json")
            gemini.write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
            gate.install_agent(codex, "codex")
            gate.install_agent(gemini, "gemini")
            c = json.loads(codex.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]
            g = json.loads(gemini.read_text(encoding="utf-8"))
            self.assertEqual(c["matcher"], "Bash")
            self.assertTrue(c["hooks"][0]["command"].endswith("agent-hook --for codex"))
            self.assertEqual((g["theme"], g["hooks"]["BeforeTool"][0]["matcher"]), ("dark", "run_shell_command"))
            gate.uninstall_agent(gemini, "gemini")
            self.assertEqual(json.loads(gemini.read_text(encoding="utf-8")), {"theme": "dark"})

    def test_uninstall_removes_only_our_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({"permissions": {"allow": ["Read"]}}), encoding="utf-8")
            gate.install_agent(path)
            gate.uninstall_agent(path)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"permissions": {"allow": ["Read"]}})

    def test_old_bash_only_install_is_upgraded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            old = {"matcher": "Bash", "hooks": [{"type": "command", "command": "py -m ezco agent-hook"}]}
            path.write_text(json.dumps({"hooks": {"PreToolUse": [old]}}), encoding="utf-8")
            gate.install_agent(path)
            pre = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
            self.assertEqual([e["matcher"] for e in pre], ["Bash|PowerShell"])

    def test_install_from_old_name_is_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            old = {"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "py -m commit_warden agent-hook"}]}
            path.write_text(json.dumps({"hooks": {"PreToolUse": [old]}}), encoding="utf-8")
            gate.install_agent(path)
            pre = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
            self.assertEqual(len(pre), 1)
            self.assertIn("-m ezco agent-hook", pre[0]["hooks"][0]["command"])


if __name__ == "__main__":
    unittest.main()
