import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from commit_warden import gate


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
    def run_hook(self, command, findings):
        stdin = io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}))
        with mock.patch.object(gate.packages, "check_packages", return_value=findings), \
                mock.patch("sys.stderr", new=io.StringIO()) as err:
            return gate.agent_hook(stdin), err.getvalue()

    def test_block_exits_2_with_reason(self):
        code, err = self.run_hook("pip install reqeusts", [
            {"severity": "BLOCK", "where": "pypi package 'reqeusts'", "reason": "does not exist"}])
        self.assertEqual(code, 2)
        self.assertIn("reqeusts", err)

    def test_warn_allows(self):
        code, _ = self.run_hook("pip install newpkg", [{"severity": "WARN", "where": "x", "reason": "new"}])
        self.assertEqual(code, 0)

    def test_bad_input_never_blocks(self):
        self.assertEqual(gate.agent_hook(io.StringIO("not json")), 0)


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
            old = {"matcher": "Bash", "hooks": [{"type": "command", "command": "py -m commit_warden agent-hook"}]}
            path.write_text(json.dumps({"hooks": {"PreToolUse": [old]}}), encoding="utf-8")
            gate.install_agent(path)
            pre = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
            self.assertEqual([e["matcher"] for e in pre], ["Bash|PowerShell"])


if __name__ == "__main__":
    unittest.main()
