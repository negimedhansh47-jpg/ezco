"""Runs real git in a throwaway folder, so this tests what actually happens on `git commit`."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from ezco import cli, hook

AWS = "AKIA" + "Z" * 16
PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)


def run(*args, cwd):
    return subprocess.run(args, cwd=cwd, capture_output=True, encoding="utf-8", errors="replace")


class HookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        run("git", "init", "-q", "-b", "main", cwd=self.repo)
        run("git", "config", "user.email", "t@example.com", cwd=self.repo)
        run("git", "config", "user.name", "t", cwd=self.repo)
        self.old_cwd = os.getcwd()
        os.chdir(self.repo)

    def tearDown(self):
        os.chdir(self.old_cwd)
        self.tmp.cleanup()

    def write(self, name, text):
        Path(self.repo, name).parent.mkdir(parents=True, exist_ok=True)
        Path(self.repo, name).write_text(text, encoding="utf-8")
        run("git", "add", name, cwd=self.repo)

    def test_only_added_lines_are_checked_with_right_line_numbers(self):
        self.write("app.py", "a = 1\n")
        run("git", "commit", "-q", "-m", "first", cwd=self.repo)
        self.write("app.py", f"a = 1\nb = 2\nKEY = '{AWS}'\n")
        findings, _, _ = cli.staged()
        self.assertEqual([f["where"] for f in findings], ["app.py:3"])

    def test_scans_staged_version_not_disk(self):
        self.write("app.py", f"KEY = '{AWS}'\n")
        Path(self.repo, "app.py").write_text("KEY = 'clean now'\n")  # fixed on disk but not re-added
        findings, _, _ = cli.staged()
        self.assertEqual(findings[0]["severity"], "BLOCK")

    def test_hidden_unicode_survives_git_decoding(self):
        self.write("rules.md", "Be helpful.\u202e hidden\n")
        findings, _, _ = cli.staged()
        self.assertIn("U+202E", findings[0]["reason"])

    def test_only_new_dependencies_are_checked(self):
        self.write("requirements.txt", "requests\n")
        run("git", "commit", "-q", "-m", "first", cwd=self.repo)
        self.write("requirements.txt", "requests\nnumpy\n")
        _, deps, _ = cli.staged()
        self.assertEqual(deps, [("numpy", "pypi")])

    def test_added_lines_that_look_like_diff_syntax_are_still_checked(self):
        # "++ x" shows as "+++ x" in the diff and was read as a file header; U+2028 split the line in two;
        # diff.noprefix in the user's config dropped the "b/" every name was expected to have
        run("git", "config", "diff.noprefix", "true", cwd=self.repo)
        self.write("a.py", f"++ x\nKEY = '{AWS}'\n")
        self.write("b.py", f"x = 1 KEY = '{AWS}'\n")
        self.write("c.py", f"KEY = '{AWS}'\n")
        findings, _, review = cli.staged()
        self.assertEqual(sorted({f["where"].split(":")[0] for f in findings}), ["a.py", "b.py", "c.py"])
        self.assertNotIn(AWS, review)

    def test_deep_text_is_redacted_per_line(self):
        self.write("x.env", "API_KEY=hunter2hunter2xyz\n")  # the "1: " prefix hid it from the line-start rule
        self.assertNotIn("hunter2hunter2xyz", cli.staged()[2])

    def test_ezcoignore(self):
        self.write(".ezcoignore", "demo/\n")
        self.write("demo/leak.py", f"KEY = '{AWS}'\n")
        findings, _, _ = cli.staged()
        self.assertEqual(findings, [])

    def test_inline_ignore_mark(self):
        self.write("app.py", f"KEY = '{AWS}'  # ezco:ignore\n")
        self.assertEqual(cli.staged()[0], [])

    def test_installed_hook_blocks_a_real_commit(self):
        hook.install()
        hook_file = Path(self.repo, ".git", "hooks", "pre-commit")
        self.assertNotIn(b"\r\n", hook_file.read_bytes())  # CRLF would break sh
        self.write("app.py", f"KEY = '{AWS}'\n")
        env = {**os.environ, "PYTHONPATH": PROJECT_ROOT}
        result = subprocess.run(["git", "commit", "-m", "leak"], cwd=self.repo, env=env,
                                capture_output=True, encoding="utf-8", errors="replace")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Commit blocked", result.stdout + result.stderr)
        self.assertIn("not an AI agent", result.stdout + result.stderr)  # the gate denies an agent's --no-verify

    def test_install_refuses_to_overwrite_someone_elses_hook(self):
        hook_file = Path(self.repo, ".git", "hooks", "pre-commit")
        hook_file.write_text("#!/bin/sh\necho mine\n")
        with self.assertRaises(SystemExit):
            hook.install()
        self.assertIn("echo mine", hook_file.read_text())

    def test_hook_from_old_name_is_replaced_not_refused(self):
        hook_file = Path(self.repo, ".git", "hooks", "pre-commit")
        hook_file.write_text("#!/bin/sh\n# installed by commit-warden\nexec python -m commit_warden hook\n")
        hook.install()
        self.assertIn("-m ezco hook", hook_file.read_text())

    def test_force_keeps_old_hook_and_uninstall_restores_it(self):
        hooks = Path(self.repo, ".git", "hooks")
        hooks.joinpath("pre-commit").write_text("#!/bin/sh\necho mine\n")
        hook.install(force=True)
        self.assertIn("echo mine", hooks.joinpath("pre-commit.old").read_text())
        self.assertIn("pre-commit.old", hooks.joinpath("pre-commit").read_text())  # old hook still runs
        hook.uninstall()
        self.assertIn("echo mine", hooks.joinpath("pre-commit").read_text())

    def test_filename_with_space(self):
        self.write("my file.py", f"KEY = '{AWS}'\n")
        self.assertEqual(cli.staged()[0][0]["where"], "my file.py:1")

    def test_committed_env_file_warns_but_example_does_not(self):
        self.write(".env", "DEBUG=1\n")
        self.write(".env.example", "DEBUG=1\n")
        wheres = [f["where"] for f in cli.staged()[0]]
        self.assertEqual(wheres, [".env"])


if __name__ == "__main__":
    unittest.main()
