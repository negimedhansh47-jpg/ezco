import unittest

from commit_warden import leaks

# Fake keys are built from pieces so this file never contains a real-looking key
# (GitHub push protection would block it, and the scanner would flag its own tests).
AWS = "AKIA" + "Q" * 16
GITHUB = "ghp_" + "a1" * 18
ANTHROPIC = "sk-ant-" + "api03-" + "b" * 40
OPENAI = "sk-" + "proj-" + "c" * 40


class LeakTests(unittest.TestCase):
    def kinds(self, text):
        return [f["reason"] for f in leaks.scan_text(text, "app.py")]

    def test_finds_provider_keys(self):
        for key, name in [(AWS, "AWS"), (GITHUB, "GitHub"), (OPENAI, "OpenAI")]:
            reasons = self.kinds(f'KEY = "{key}"')
            self.assertTrue(any(name in r for r in reasons), (key, reasons))

    def test_anthropic_key_is_not_also_called_openai(self):
        reasons = self.kinds(f"k = '{ANTHROPIC}'")
        self.assertTrue(any("Anthropic" in r for r in reasons))
        self.assertFalse(any("OpenAI" in r for r in reasons))

    def test_private_key(self):
        self.assertIn("Private key", self.kinds("-----BEGIN RSA " + "PRIVATE KEY-----")[0])

    def test_never_prints_whole_secret(self):
        reason = self.kinds(f'KEY = "{AWS}"')[0]
        self.assertNotIn(AWS, reason)

    def test_line_number_and_revoke_link(self):
        finding = leaks.scan_text(f"x = 1\nKEY = '{AWS}'", "app.py")[0]
        self.assertEqual(finding["where"], "app.py:2")
        self.assertIn("aws.amazon.com", finding["fix"]["url"])

    def test_generic_password_warns(self):
        finding = leaks.scan_text('db_password = "hunter2hunter2"', "app.py")[0]
        self.assertEqual(finding["severity"], "WARN")

    def test_provider_key_reported_once(self):
        self.assertEqual(len(self.kinds(f'GITHUB_TOKEN = "{GITHUB}"')), 1)

    def test_placeholders_are_ignored(self):
        self.assertEqual(self.kinds('api_key = "your-api-key-here"'), [])
        self.assertEqual(self.kinds('token = "${GITHUB_TOKEN}"'), [])

    def test_clean_code_is_clean(self):
        self.assertEqual(self.kinds("print('hello world')\nx = os.environ['API_KEY']"), [])


if __name__ == "__main__":
    unittest.main()
