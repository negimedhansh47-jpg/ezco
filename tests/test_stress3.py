"""Stress test 3 (2026-11-28): secrets, CLI and commit-hook bugs found by a hostile first-run test.
Keys are built at run time from pieces, so no real-looking key is stored in this repo."""

import base64
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

from ezco import cli, deep, hook, leaks

R = "q7Zx2Lm9Pv4Nr8Tw1Yb3Cd6Fg5Hj0Kk"
GH = "ghp_" + R + "abcde"


def blocks(text, filename="a.py"):
    return [f["reason"] for f in leaks.scan_text(text, filename) if f["severity"] == "BLOCK"]


def run_cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            code = cli.main(list(argv))
        except SystemExit as exit_:
            code = exit_.code
    return code, out.getvalue()


class Secrets(unittest.TestCase):
    def test_new_key_kinds(self):
        for text, filename in [("-----BEGIN PGP PRIVATE KEY" + " BLOCK-----", "k.asc"),
                               ("//registry.npmjs.org/:_authToken=npm_" + R + "abcde", ".npmrc"),
                               ("password = pypi-AgEIcHlwaS5vcmc" + R * 2, ".pypirc"),
                               ("aws_secret_access_key = " + R + "wXyZ12345", "credentials"),
                               ("t = 'hf_" + R + "abc'", "a.py"), ("t = 'glpat-" + R[:20] + "'", "a.py"),
                               ("u = 'https://hooks.slack.com/services/T01ABCDEF/B01ABCDEF/" + R[:24] + "'", "a.py"),
                               ("token = " + R, "config.toml")]:
            self.assertTrue(blocks(text, filename), text)

    def test_split_and_encoded_keys(self):
        self.assertTrue(any("split" in r for r in blocks("t = '" + GH[:20] + "' + '" + GH[20:] + "'")))
        self.assertTrue(any("base64" in r for r in blocks("b = '" + base64.b64encode(GH.encode()).decode() + "'")))
        self.assertEqual(len(blocks("t = '" + GH + "' + 'x'")), 1)  # a plain key is reported once, not twice

    def test_encoded_key_is_redacted_before_deep(self):
        text = "b = '" + base64.b64encode(GH.encode()).decode() + "'"
        self.assertIn("[REDACTED:base64]", leaks.redact(text))

    def test_placeholders_stay_quiet(self):
        self.assertEqual(blocks('API_KEY = "sk_live_abc123xyz789"'), [])


class Cli(unittest.TestCase):
    def test_missing_path_is_an_error_not_all_clear(self):
        code, out = run_cli("scan", "no-such-file-zz")
        self.assertEqual(code, 2)
        self.assertNotIn("all clear", out)

    def test_non_utf8_file_is_still_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, ".env")
            p.write_bytes(b"API_KEY=" + R.encode() + b"\n\xe9\n")
            code, out = run_cli("scan", str(p))
        self.assertEqual(code, 1, out)

    def test_binary_file_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "img.png")
            p.write_bytes(b"\x89PNG\0\0" + chr(0x202E).encode() + b"\xff" * 50)  # bytes that decode to a bidi char
            code, out = run_cli("scan", str(p))
        self.assertEqual(code, 0, out)

    def test_version(self):
        code, out = run_cli("--version")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("ezco "))


class Deep(unittest.TestCase):
    def test_bad_key_says_so(self):
        def post(*_):
            raise urllib.error.HTTPError("u", 401, "Unauthorized", {}, None)
        old = os.environ.get("GROQ_API_KEY")
        os.environ["GROQ_API_KEY"] = "dummy"
        try:
            _, note = deep.review("x = 1", post=post, env_file="none")
        finally:
            os.environ.pop("GROQ_API_KEY") if old is None else os.environ.__setitem__("GROQ_API_KEY", old)
        self.assertIn("401", note)
        self.assertIn("GROQ_API_KEY", note)


@unittest.skipIf(sys.platform == "win32", "Windows can't name a file with a double quote")
class QuotedFilename(unittest.TestCase):
    def test_file_with_quote_in_name_is_checked(self):
        with tempfile.TemporaryDirectory() as repo:
            git = lambda *a: subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True)
            git("init", "-q")
            Path(repo, 'we"ird.py').write_text("t = '" + GH + "'\n")
            git("add", "-A")
            old = os.getcwd()
            os.chdir(repo)
            try:
                lines = hook.added_lines()
            finally:
                os.chdir(old)
        self.assertIn('we"ird.py', lines)


if __name__ == "__main__":
    unittest.main()
