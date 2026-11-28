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

    def test_evasions_are_seen(self):
        # stress test 3: each of these hid the install from 0.1.0
        commands = ["sudo pip install x9", "env A=1 pip install x9", "A=1 pip install x9", "pip -q install x9",
                    "python -I -m pip install x9", "py -3.12 -m pip install x9", "bash -c " + chr(34) + "pip install x9" + chr(34),
                    "sh -c 'npm install x9'", "cmd /c pip install x9", "powershell -Command 'pip install x9'",
                    "cd a & pip install x9", "(pip install x9)", "echo $(pip install x9)", "& pip install x9",
                    "C:" + chr(92) + "Py" + chr(92) + "python.exe -m pip install x9",
                    ".venv" + chr(92) + "Scripts" + chr(92) + "pip.exe install x9", "uv tool install x9",
                    "npm exec x9", "yarn global add x9", "npx -p x9 cmd", "npx --package=x9 cmd", "uvx --from x9 cmd",
                    "iex 'pip install x9'", "xargs pip install x9", "echo `pip install x9`"]
        for command in commands:
            self.assertIn("x9", [n for n, _ in gate.parse_install(command)], command)

    def test_flag_values_are_not_packages(self):
        # 0.1.0 looked these values up as packages and denied `uv add --group dev pytest` ("dev" doesn't exist)
        cases = {"pip install --trusted-host pypi.org requests": ["requests"], "uv add --group dev pytest": ["pytest"],
                 "npm install --tag beta react": ["react"], "pnpm add --filter web react": ["react"],
                 "pip install --only-binary :all: numpy": ["numpy"], "npx -p typescript tsc --init": ["typescript"],
                 "uvx --with extra black": ["black", "extra"], "git commit -m 'a; pip install foo'": []}
        for command, expected in cases.items():
            self.assertEqual(sorted(n for n, _ in gate.parse_install(command)), expected, command)

    def test_argv_list_command(self):
        with mock.patch("ezco.packages.check_packages", return_value=[]) as check:
            gate.agent_hook(io.StringIO(json.dumps({"tool_input": {"command": ["pip", "install", "x9"]}})))
        self.assertEqual(check.call_args[0][0], [("x9", "pypi")])


class DependencyFiles(unittest.TestCase):
    def test_which_files(self):
        cases = {"pip install -r requirements.txt": ["requirements.txt"], "uv pip install -r a/dev.txt x": ["a/dev.txt"],
                 "pip install --requirement=r.txt": ["r.txt"], "pip install -rr.txt": ["r.txt"],
                 "npm install": ["package.json"], "npm i --save-dev": ["package.json"], "pnpm install -r": ["package.json"],
                 "yarn install": ["package.json"], "npm install lodash": [], "npm run build": [], "pip install x": [],
                 "npm install --prefix web": ["package.json"]}
        for command, expected in cases.items():
            self.assertEqual(gate.dependency_files(command), expected, command)

    def git(self, folder, *args):
        import subprocess
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=folder, capture_output=True)

    def test_only_added_names_are_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            req, pkg = Path(tmp, "requirements.txt"), Path(tmp, "package.json")
            req.write_text("requests\nour-private-lib\n", encoding="utf-8")
            pkg.write_text(json.dumps({"dependencies": {"left-pad": "1"}}), encoding="utf-8")
            self.assertEqual(gate.added_dependencies(req), [("our-private-lib", "pypi"), ("requests", "pypi")])  # no git
            self.git(tmp, "init", "-q")
            self.git(tmp, "add", ".")
            self.git(tmp, "commit", "-qm", "init")
            req.write_text(chr(0xFEFF) + "requests\nour-private-lib\nreqeusts-toolbeltz  # agent added\n", encoding="utf-8")
            pkg.write_text(json.dumps({"dependencies": {"left-pad": "1"}, "devDependencies": {"x9": "1"}}), encoding="utf-8")
            self.assertEqual(gate.added_dependencies(req), [("reqeusts-toolbeltz", "pypi")])
            self.assertEqual(gate.added_dependencies(pkg), [("x9", "npm")])
            req.write_text("--index-url https://pypi.corp/simple\nnew-internal\n", encoding="utf-8")
            self.assertEqual(gate.added_dependencies(req), [])  # private index: a PyPI 404 proves nothing
            self.assertEqual(gate.added_dependencies(Path(tmp, "missing.txt")), [])
            pkg.write_text("{broken", encoding="utf-8")
            self.assertEqual(gate.added_dependencies(pkg), [])

    def test_hook_reads_the_file_in_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("x9\n", encoding="utf-8")
            event = {"cwd": tmp, "tool_input": {"command": "pip install -r requirements.txt"}}
            with mock.patch("ezco.packages.check_packages", return_value=[]) as check:
                gate.agent_hook(io.StringIO(json.dumps(event)))
            self.assertEqual(check.call_args[0][0], [("x9", "pypi")])


class SkipsHooks(unittest.TestCase):
    def test_no_verify_is_seen(self):
        q = chr(34)
        for command in ["git commit --no-verify -m x", "git commit -n -m x", "git commit -anm x", "git commit -nm x",
                        "git -C repo commit --no-verif -m x", "git -c a=b commit -m x -n", "cd a && git commit -qn",
                        "bash -c " + q + "git commit --no-verify -m x" + q, "git commit --amend --no-edit -n",
                        "C:/Git/cmd/git.exe commit -n", "git commit --message=a -n", "git commit --verify --no-verify"]:
            self.assertTrue(gate.skips_hooks(command), command)

    def test_other_commands_allowed(self):
        q = chr(34)
        for command in ["git commit -m x", "git commit -mn", "git commit -m -n", "git commit -m " + q + "-n x" + q,
                        "git commit --author -n -m x", "git commit -F -n", "git commit -- -n", "git push --no-verify",
                        "git commit -Sn -m x", "git commit --no-ver -m x", "git commit --no-verify --verify",
                        "echo git commit -n", "git log -n 3", "git commit -am " + q + "skip -n" + q]:
            self.assertFalse(gate.skips_hooks(command), command)

    def test_multi_line_commands(self):
        # Claude Code commits with a heredoc message; a flag after it sat on a line of its own
        q, s, bt, bs = chr(34), chr(39), chr(96), chr(92)
        heredoc = "git commit -m " + q + "$(cat <<" + s + "EOF" + s + "\nTitle\n\ndon" + s + "t {}\nEOF\n)" + q
        self.assertTrue(gate.skips_hooks(heredoc.format("x") + " --no-verify"))
        self.assertTrue(gate.skips_hooks("git commit -m @" + s + "\nwip\n" + s + "@ --no-verify"))
        self.assertTrue(gate.skips_hooks("git commit " + bs + "\n  -n -m x"))
        self.assertFalse(gate.skips_hooks(heredoc.format(bt + "git commit --no-verify" + bt)))  # only mentioned
        self.assertEqual(gate.parse_install(heredoc.format("pip install x9")), [])  # message text, not a command
        self.assertEqual(gate.parse_install("pip install " + bs + "\n  x9"), [("x9", "pypi")])
        self.assertEqual(gate.parse_install("cd C:" + bs + "d" + bs + "\npip install x9"), [("x9", "pypi")])
        self.assertEqual(gate.parse_install("echo " + s + "a\npip install x9"), [("x9", "pypi")])  # never closes

    def test_heredoc_and_here_string_bodies(self):
        # an apostrophe in a body is text: it must not open a quote that hides or invents commands
        q, s, bt = chr(34), chr(39), chr(96)
        self.assertTrue(gate.skips_hooks("git commit -m @" + s + "\nFix: don" + s + "t crash\n" + s + "@ --no-verify"))
        self.assertFalse(gate.skips_hooks("git commit -m @" + s + "\ndon" + s + "t\ngit commit -n\n" + s + "@"))
        self.assertTrue(gate.skips_hooks("git commit -m @" + q + "\nit" + s + "s $(date)\n" + q + "@ --no-verify"))
        self.assertTrue(gate.skips_hooks("git commit -m @" + s + "\nwip\n" + s + "@ -n; pwsh -File post.ps1"))
        two = "cat > a <<" + s + "EOF" + s + "\ndon" + s + "t\nEOF\nnpm i x9\ncat > b <<-EOF\n\tit" + s + "s\n\tEOF"
        self.assertEqual(gate.parse_install(two), [("x9", "npm")])
        # a body may still run: read line by line unless it sits inside an open quote that nothing runs
        b = "\npip install x9\n"
        for command in ["bash <<" + s + "EOF" + s + b + "EOF", "cat <<EOF |" + b + "EOF\nsh", "bash \\\n<<EOF" + b + "EOF",
                        "source /dev/stdin <<EOF" + b + "EOF", ". /dev/stdin <<EOF" + b + "EOF", "sudo -s <<EOF" + b + "EOF",
                        "cat > i.sh <<" + s + "EOF" + s + b + "EOF\nbash i.sh", "ssh host <<EOF" + b + "EOF",
                        "eval " + q + "$(cat <<" + s + "EOF" + s + b + "EOF\n)" + q, "@" + s + b + s + "@ | iex",
                        "$c = @" + s + b + s + "@\niex $c", "@" + q + "\n$(pip install x9)\n" + q + "@",
                        "git commit -m " + q + "$(cat <<EOF\n$(pip install x9)\nEOF\n)" + q,
                        "cat <<EOF\n" + bt + "pip install x9" + bt + "\nEOF", "echo " + q + "$(date) <<X" + q + b + "X",
                        "echo " + q + "<<X" + q + b + "X", "echo a # <<X" + b + "X", "cat <<X" + b.rstrip(),
                        "echo " + s + "user@" + s + b + s + "@"]:
            self.assertEqual(gate.parse_install(command), [("x9", "pypi")], command)
        self.assertEqual(gate.parse_install("git commit -m @" + s + b + s + "@"), [])  # a message nothing runs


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

    def test_gate_gives_up_sooner_than_the_commit_check(self):
        import urllib.error
        with mock.patch.object(gate.packages, "TIMEOUT", 10), \
                mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")) as urlopen:
            with self.assertRaises(urllib.error.URLError):
                gate.packages.fetch_json("https://pypi.org/pypi/x9/json")  # commit hook and scan path
            self.assertEqual(urlopen.call_args.kwargs["timeout"], 10)
            with mock.patch("sys.stdout", new=io.StringIO()):
                gate.agent_hook(io.StringIO(json.dumps({"tool_input": {"command": "pip install x9-not-real"}})))
            self.assertEqual(urlopen.call_args.kwargs["timeout"], gate.GATE_TIMEOUT)

    def test_no_verify_commit_denied(self):
        for harness in ("claude", "codex"):
            code, out = self.run_hook("git commit --no-verify -m wip", [], harness)
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("ask the user", json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertEqual(json.loads(self.run_hook("git commit -n -m wip", [], "gemini")[1])["decision"], "deny")
        self.assertEqual(self.run_hook("git commit -m wip", []), (0, ""))

    def test_warn_allows(self):
        code, out = self.run_hook("pip install newpkg", [{"severity": "WARN", "where": "x", "reason": "new"}])
        self.assertEqual((code, out), (0, ""))
        self.assertEqual(self.run_hook("ls", [], "gemini")[1].strip(), "{}")  # Gemini wants JSON even to allow

    def test_bad_input_never_blocks(self):
        for fail_closed in (False, True):  # even fail-closed: unreadable input may not be an install at all
            with mock.patch("sys.stdout", new=io.StringIO()) as out:
                self.assertEqual(gate.agent_hook(io.StringIO("not json"), "gemini", fail_closed), 0)
            self.assertEqual(out.getvalue().strip(), "{}")

    def test_gate_turns_on_strict_new(self):
        with mock.patch.object(gate.packages, "STRICT_NEW", False):
            self.run_hook("ls", [])
            self.assertTrue(gate.packages.STRICT_NEW)

    def test_fail_closed_denies_what_it_could_not_check(self):
        unchecked = [{"severity": "WARN", "where": "pypi package 'x9'", "reason": gate.packages.UNCHECKED + " (URLError)"}]
        self.assertEqual(self.run_hook("pip install x9", unchecked), (0, ""))  # default: fail open
        stdin = io.StringIO(json.dumps({"tool_input": {"command": "pip install x9"}}))
        with mock.patch.object(gate.packages, "check_packages", return_value=unchecked), \
                mock.patch("sys.stderr", new=io.StringIO()), mock.patch("sys.stdout", new=io.StringIO()) as out:
            gate.agent_hook(stdin, "claude", fail_closed=True)
        self.assertEqual(json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"], "deny")
        # a crash after the install was read is denied too; plain WARNs and non-installs still pass
        for findings, command, denied in ((RuntimeError("boom"), "pip install x9", True),
                                          ([{"severity": "WARN", "where": "x", "reason": "new"}], "pip install x9", False),
                                          ([], "ls", False)):
            stdin = io.StringIO(json.dumps({"tool_input": {"command": command}}))
            kw = {"side_effect": findings} if isinstance(findings, Exception) else {"return_value": findings}
            with mock.patch.object(gate.packages, "check_packages", **kw), \
                    mock.patch("sys.stderr", new=io.StringIO()), mock.patch("sys.stdout", new=io.StringIO()) as out:
                gate.agent_hook(stdin, "claude", fail_closed=True)
            self.assertEqual("deny" in out.getvalue(), denied, command)

    def test_fail_closed_is_written_into_the_hook_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            gate.install_agent(path, fail_closed=True)
            command = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            self.assertTrue(command.endswith("agent-hook --fail-closed"))
            gate.install_agent(path)  # reinstall without it replaces, not duplicates
            groups = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
            self.assertEqual(len(groups), 1)
            self.assertNotIn("--fail-closed", groups[0]["hooks"][0]["command"])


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

    def test_spaced_python_path(self):
        # Gemini CLI runs hooks in PowerShell on Windows, which runs a quoted path only after `&`
        spaced = "C:" + chr(92) + "Program Files" + chr(92) + "py" + chr(92) + "python.exe"
        with mock.patch("sys.executable", spaced), mock.patch("sys.platform", "win32"):
            self.assertTrue(gate.hook_command("gemini").startswith("& " + chr(34) + "C:/Program Files/"))
            self.assertTrue(gate.hook_command("claude").startswith(chr(34)))  # Claude Code may use bash: no &
        with mock.patch("sys.executable", "/usr/bin/python3"), mock.patch("sys.platform", "linux"):
            self.assertEqual(gate.hook_command("gemini"), "/usr/bin/python3 -m ezco agent-hook --for gemini")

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
