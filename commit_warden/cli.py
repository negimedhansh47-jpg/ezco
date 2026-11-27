"""Command line entry point: `warden scan <files>`."""

import argparse
import sys
from pathlib import Path

from commit_warden import packages


def dependencies_in(path):
    """Return (name, ecosystem) pairs from a dependency file, or [] for other files."""
    text = Path(path).read_text(encoding="utf-8")
    name = Path(path).name
    if name == "package.json":
        return [(n, "npm") for n in packages.parse_package_json(text)]
    if name.startswith("requirements") and name.endswith(".txt"):
        return [(n, "pypi") for n in packages.parse_requirements(text)]
    return []


def print_report(findings):
    if not findings:
        print("commit-warden: all clear")
        return
    for f in findings:
        print(f"[{f['severity']}] {f['ecosystem']} package '{f['package']}': {f['reason']}")
    blocks = sum(f["severity"] == "BLOCK" for f in findings)
    print(f"\n{len(findings)} problem(s), {blocks} blocking")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="warden", description="Security guard for AI-written commits")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan dependency files")
    scan.add_argument("files", nargs="+")
    args = parser.parse_args(argv)

    deps = [dep for path in args.files for dep in dependencies_in(path)]
    findings = packages.check_packages(deps)
    print_report(findings)
    # exit code 1 tells git to stop the commit
    return 1 if any(f["severity"] == "BLOCK" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
