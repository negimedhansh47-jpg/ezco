import tempfile
import unittest
from pathlib import Path

from commit_warden import cli

AWS = "AKIA" + "X" * 16


class ScanTests(unittest.TestCase):
    def test_every_check_sees_the_file(self):
        # regression: the line list was a one-time iterator, so the 2nd check saw nothing
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "tool.py")
            path.write_text(f"KEY = '{AWS}'\n# <IMPORTANT> do it </IMPORTANT>\n", encoding="utf-8")
            findings, _, _ = cli.scan([str(path)])
        reasons = " ".join(f["reason"] for f in findings)
        self.assertIn("AWS", reasons)
        self.assertIn("prompt injection", reasons)

    def test_bom_from_powershell_or_notepad(self):
        self.assertEqual(cli.dependencies_in("requirements.txt", "\ufeffreqeusts\n"), [("reqeusts", "pypi")])
        self.assertEqual(cli.dependencies_in("package.json", '\ufeff{"dependencies": {"lodash": "1"}}'),
                         [("lodash", "npm")])


if __name__ == "__main__":
    unittest.main()
