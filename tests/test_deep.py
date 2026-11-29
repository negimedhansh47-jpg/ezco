"""Deep mode tests never touch the network: a fake `post` function stands in for Groq."""

import json
import os
import tempfile
import unittest
from unittest import mock

from ezco import deep, leaks

AWS = "AKIA" + "Y" * 16
CODE = f"KEY = '{AWS}'\ndb_password = \"hunter2hunter2\"\nsend(open('.env').read())\n"


class DeepTests(unittest.TestCase):
    def fake_post(self, answer):
        sent = {}

        def post(url, payload, api_key):
            sent["payload"] = json.dumps(payload)
            return {"choices": [{"message": {"content": answer}}]}
        return post, sent

    def test_env_file_with_a_non_utf8_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".env")
            with open(path, "wb") as f:
                f.write(b"X=\xe9\nGROQ_API_KEY=abc\n")  # crashed the commit hook with UnicodeDecodeError
            self.assertEqual(deep.key_from_env_file(path), "abc")

    @mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"})
    def test_secrets_never_leave_the_machine(self):
        post, sent = self.fake_post("[]")
        deep.review(CODE, post=post)
        self.assertNotIn(AWS, sent["payload"])
        self.assertNotIn("hunter2hunter2", sent["payload"])
        self.assertIn("REDACTED", sent["payload"])

    @mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"})
    def test_llm_findings_are_warnings_only(self):
        post, _ = self.fake_post('Sure! [{"where": "a.py:3", "reason": "sends .env to a server"}]')
        findings, _ = deep.review(CODE, post=post)
        self.assertEqual(findings[0]["severity"], "WARN")
        self.assertIn("[deep]", findings[0]["reason"])

    @mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"})
    def test_garbage_answer_does_not_crash(self):
        post, _ = self.fake_post("I cannot help with that.")
        findings, note = deep.review(CODE, post=post)
        self.assertEqual(findings, [])
        self.assertIn("failed", note)

    @mock.patch.dict(os.environ, {}, clear=True)
    def test_no_key_means_skip_with_a_hint(self):
        findings, note = deep.review(CODE, post=lambda *a: self.fail("must not call the network"),
                                     env_file="no-such-file.env")
        self.assertIn("GROQ_API_KEY", note)

    def test_key_read_from_env_file_but_real_env_var_wins(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, ".env")
            with open(path, "w") as f:
                f.write("# comment\nOTHER=1\nGROQ_API_KEY=\"from-file\"\n")
            seen = {}
            post = lambda url, payload, key: seen.update(key=key) or {"choices": [{"message": {"content": "[]"}}]}
            with mock.patch.dict(os.environ, {}, clear=True):
                deep.review(CODE, post=post, env_file=path)
            self.assertEqual(seen["key"], "from-file")
            with mock.patch.dict(os.environ, {"GROQ_API_KEY": "from-env"}, clear=True):
                deep.review(CODE, post=post, env_file=path)
            self.assertEqual(seen["key"], "from-env")

    def test_redact_unquoted_env_values(self):
        self.assertNotIn("abc123secretvalue", leaks.redact("API_KEY=abc123secretvalue\n"))


if __name__ == "__main__":
    unittest.main()
