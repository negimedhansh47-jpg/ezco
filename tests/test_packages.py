import unittest
from datetime import datetime, timedelta, timezone

from commit_warden import packages

NOW = datetime(2026, 11, 27, tzinfo=timezone.utc)
OLD_AND_POPULAR = {"created": NOW - timedelta(days=3000), "weekly_downloads": 1_000_000}


class ParseTests(unittest.TestCase):
    def test_requirements(self):
        text = "requests>=2.0  # http\n-r other.txt\n\nflask[async]==3.0\nnumpy ; python_version>'3'\n"
        self.assertEqual(packages.parse_requirements(text), ["requests", "flask", "numpy"])

    def test_package_json(self):
        text = '{"dependencies": {"express": "^4"}, "devDependencies": {"@types/node": "^20"}}'
        self.assertEqual(packages.parse_package_json(text), ["express", "@types/node"])


class AssessTests(unittest.TestCase):
    def test_missing_package_blocks(self):
        result = packages.assess("totally-fake-pkg", "pypi", None, NOW)
        self.assertEqual(result[0][0], "BLOCK")

    def test_missing_lookalike_suggests_real_name(self):
        result = packages.assess("requets", "pypi", None, NOW)
        self.assertIn("did you mean 'requests'", result[0][1])

    def test_healthy_package_is_clean(self):
        self.assertEqual(packages.assess("requests", "pypi", OLD_AND_POPULAR, NOW), [])

    def test_new_package_warns(self):
        info = {"created": NOW - timedelta(days=3), "weekly_downloads": 1_000_000}
        self.assertIn("3 days ago", packages.assess("express", "npm", info, NOW)[0][1])

    def test_low_downloads_warns(self):
        info = {"created": NOW - timedelta(days=3000), "weekly_downloads": 12}
        self.assertIn("12 downloads", packages.assess("express", "npm", info, NOW)[0][1])

    def test_lookalike_warns(self):
        result = packages.assess("requets", "pypi", OLD_AND_POPULAR, NOW)
        self.assertIn("'requests'", result[0][1])

    def test_bad_name_never_reaches_network(self):
        findings = packages.check_packages([("../../evil?x=1", "pypi")])
        self.assertEqual(findings[0]["reason"], "not a valid package name")


if __name__ == "__main__":
    unittest.main()
