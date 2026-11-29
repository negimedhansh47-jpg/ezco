import unittest

from ezco import leaks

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

    def test_lookalike_names_are_clean(self):
        self.assertEqual(self.kinds('tokenizer = "bert-base-uncased"\nauthor = "Jane Smith"'), [])

    def severity(self, text, name="app.py"):
        return [f["severity"] for f in leaks.scan_text(text, name)]

    def test_password_in_remote_url_blocks(self):
        self.assertEqual(self.severity('DB = "postgres://admin:Xk9pQ2mZ7r@db.prod.example.com/app"'), ["BLOCK"])

    def test_local_dev_database_url_is_fine(self):
        self.assertEqual(self.severity('DB = "postgres://postgres:postgres@localhost:5432/app"'), [])
        self.assertEqual(self.severity("DATABASE_URL=postgres://app:Kq8sLm2Pz9@db:5432/app", ".env"), [])

    def test_random_looking_generic_secret_blocks_but_word_only_warns(self):
        self.assertEqual(self.severity('SECRET_KEY = "9f8e7d6c5b4a3f2e1d0c9b8a"'), ["BLOCK"])
        self.assertEqual(self.severity('db_password = "hunter2hunter2"'), ["WARN"])

    def test_unquoted_env_value(self):
        self.assertEqual(self.severity("API_KEY=a1B2c3D4e5F6g7H8i9J0", ".env"), ["BLOCK"])

    def test_jwt_warns(self):
        jwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".abcdefghijklmnop"
        self.assertEqual(self.severity(f'auth = "Bearer {jwt}"'), ["WARN"])

    def test_huge_line_is_fast(self):
        # regression: one 20,000-char line used to take 29 seconds
        import time
        start = time.perf_counter()
        leaks.scan_text("a-" * 200_000, "big.min.js")
        self.assertLess(time.perf_counter() - start, 2)

    def test_local_host_is_the_whole_host_and_inline_comment(self):
        found = lambda line, f="x.py": [x["severity"] for x in leaks.scan_lines([(1, line)], f)]
        self.assertTrue(found("postgres://admin:Zq8xPw2LmN@localhost.evil.com/db"))  # was skipped as local
        self.assertFalse(found("postgres://admin:Zq8xPw2LmN@localhost:5432/db"))
        self.assertFalse(found("x = 'postgres://admin:Zq8xPw2LmN@db'"))
        self.assertTrue(found("DB_PASSWORD=Zq8xPw2LmN4v # prod", ".env"))  # the comment hid it


if __name__ == "__main__":
    unittest.main()
