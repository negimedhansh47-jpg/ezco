import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from ezco import packages

NOW = datetime(2026, 11, 27, tzinfo=timezone.utc)
OLD_AND_POPULAR = {"created": NOW - timedelta(days=3000), "weekly_downloads": 1_000_000}


class ParseTests(unittest.TestCase):
    def test_requirements(self):
        text = "requests>=2.0  # http\n-r other.txt\n\nflask[async]==3.0\nnumpy ; python_version>'3'\n"
        self.assertEqual(packages.parse_requirements(text), ["requests", "flask", "numpy"])

    def test_package_json(self):
        text = '{"dependencies": {"express": "^4"}, "devDependencies": {"@types/node": "^20"}}'
        self.assertEqual(packages.parse_package_json(text), ["express", "@types/node"])

    def test_non_registry_versions_are_skipped(self):
        text = ('{"dependencies": {"a": "file:../a", "b": "workspace:*", "c": "github:u/c", '
                '"d": "npm:real@1", "e": "user/repo", "ok": "1.2.3"}}')
        self.assertEqual(packages.parse_package_json(text), ["ok"])

    def test_requirements_urls_paths_and_ignore_mark(self):
        text = "git+https://github.com/u/p.git\n./local_pkg\nname @ https://x/y.whl\nfoo  # ezco:ignore\nflask\n"
        self.assertEqual(packages.parse_requirements(text), ["flask"])

    def test_pyproject(self):
        text = '[project]\ndependencies = ["httpx>=0.27", "rich"]\n[project.optional-dependencies]\ndev = ["pytest"]\n'
        self.assertEqual(packages.parse_pyproject(text), ["httpx", "rich", "pytest"])

    def test_more_sections(self):
        # 0.2.1: PEP 735 groups, Poetry, optional and peer npm deps were not read before
        text = ('[dependency-groups]\ntest = ["pytest>=8", {include-group = "lint"}]\nlint = ["ruff"]\n'
                '[tool.poetry.dependencies]\npython = "^3.11"\nfastapi = "^0.110"\nlocal = {path = "../local"}\n'
                'corp = {version = "1", source = "private"}\nboth = [{version = "1", python = "<3.12"}]\n'
                '[tool.poetry.dev-dependencies]\nblack = "*"\n[tool.poetry.group.docs.dependencies]\nmkdocs = "^1"\n'
                '[tool.poetry.group.bad]\ndependencies = "x"\n')
        self.assertEqual(packages.parse_pyproject(text), ["pytest", "ruff", "fastapi", "both", "black", "mkdocs"])
        text = '{"optionalDependencies": {"fsevents": "2"}, "peerDependencies": {"react": ">=18"}}'
        self.assertEqual(packages.parse_package_json(text), ["fsevents", "react"])
        self.assertEqual(packages.parse_pyproject('dependency-groups = "x"\n[tool]\npoetry = 1\n'), [])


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

    def test_sibling_package_is_not_a_typo(self):
        # regression: mcp-server-git was flagged as a typo of mcp-server-fetch
        self.assertEqual(packages.assess("mcp-server-git", "pypi", OLD_AND_POPULAR, NOW), [])

    def test_edit_distance(self):
        self.assertEqual(packages.edit_distance("lodahs", "lodash"), 1)  # swapped letters = 1 typo
        self.assertEqual(packages.edit_distance("expresss", "express"), 1)

    def test_npm_typosquat_blocks(self):
        barely_used = {"created": NOW - timedelta(days=900), "weekly_downloads": 40}
        result = packages.assess("lodahs", "npm", barely_used, NOW)
        self.assertIn(("BLOCK", "looks like a typo of popular package 'lodash' and is barely used - likely typosquat"), result)

    def test_npm_typo_that_does_not_exist_suggests_name(self):
        self.assertIn("did you mean 'express'", packages.assess("expresss", "npm", None, NOW)[0][1])

    def test_brand_new_and_unused_blocks_only_in_the_gate(self):
        # 0.2.2: a hallucinated name an attacker registered is new and unused; the gate (STRICT_NEW) denies it
        fresh = {"created": NOW - timedelta(days=3), "weekly_downloads": 0}
        for strict in (True, False):
            with mock.patch.object(packages, "STRICT_NEW", strict):
                self.assertEqual("BLOCK" in [s for s, _ in packages.assess("zq-agent-kit", "pypi", fresh, NOW)], strict)
                for info in ({"created": NOW - timedelta(days=3), "weekly_downloads": None},  # stats fetch failed
                             {"created": NOW - timedelta(days=3), "weekly_downloads": 900},   # new but used
                             {"created": NOW - timedelta(days=900), "weekly_downloads": 3}):  # old and small
                    self.assertNotIn("BLOCK", [s for s, _ in packages.assess("zq-agent-kit", "pypi", info, NOW)], info)
                unknown = {"created": NOW - timedelta(days=3), "weekly_downloads": None}
                reasons = [r for _, r in packages.assess("zq-agent-kit", "pypi", unknown, NOW)]
                self.assertEqual(any(r.startswith(packages.UNCHECKED) for r in reasons), strict)  # --fail-closed denies it

    def test_stats_404_means_zero_but_errors_stay_unknown(self):
        import urllib.error
        created = [{"upload_time_iso_8601": "2026-11-26T00:00:00Z"}]
        def fake(url, stats):
            return {"releases": {"1.0": created}} if "pypi.org" in url else stats(url)
        def missing(url):
            return None  # fetch_json turns a 404 into None
        def limited(url):
            raise urllib.error.HTTPError(url, 429, "Too Many Requests", None, None)
        with mock.patch.object(packages, "fetch_json", side_effect=lambda u: fake(u, missing)):
            self.assertEqual(packages.pypi_info("zq")["weekly_downloads"], 0)
        with mock.patch.object(packages, "fetch_json", side_effect=lambda u: fake(u, limited)):
            self.assertIsNone(packages.pypi_info("zq")["weekly_downloads"])
        def slow(url):
            raise TimeoutError  # a read timeout is not a URLError: it marked a real package "could not check"
        with mock.patch.object(packages, "fetch_json", side_effect=lambda u: fake(u, slow)):
            self.assertIsNone(packages.pypi_info("zq")["weekly_downloads"])
        with mock.patch.object(packages, "fetch_json", side_effect=lambda u: {"time": {}} if "registry" in u else None):
            self.assertEqual(packages.npm_info("zq")["weekly_downloads"], 0)

    def test_ezco_does_not_flag_itself(self):
        # 0.2.2: `pip install -U ezco` was denied as a typo of 'ecos' with no download record
        with mock.patch.object(packages, "pypi_info", side_effect=AssertionError("no lookup")):
            self.assertEqual(packages.check_one("ezco", "pypi"), [])
        self.assertIsNone(packages.lookalike("ezco", "pypi"))

    def test_allow_file_skips_the_check(self):
        # a real new package (yours, last week's library) was denied with no way past it short of editing code
        import tempfile
        from pathlib import Path
        new_unused = {"created": datetime.now(timezone.utc), "weekly_downloads": 3}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(packages, "STRICT_NEW", True), \
                mock.patch.object(packages, "pypi_info", return_value=new_unused):
            allow = Path(tmp) / ".ezco-allow"
            blocked = lambda name: "BLOCK" in [f["severity"] for f in packages.check_one(name, "pypi")]
            with mock.patch.object(packages, "ALLOW_FILE", allow):
                self.assertTrue(blocked("my_new-pkg"))  # no file yet
                allow.write_bytes("﻿# mine\nMy-New.Pkg  # released today\r\n".encode("utf-8"))
                self.assertEqual(packages.check_one("my_new-pkg", "pypi"), [])
                self.assertTrue(blocked("other-pkg"))

    def test_bad_name_never_reaches_network(self):
        findings = packages.check_packages([("../../evil?x=1", "pypi")])
        self.assertEqual(findings[0]["reason"], "not a valid package name")


if __name__ == "__main__":
    unittest.main()
