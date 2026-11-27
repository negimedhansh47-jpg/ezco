"""Command line entry point: `warden scan <files>`."""

import argparse
import sys
from pathlib import Path

from commit_warden import leaks, packages


def dependencies_in(path, text):
    """Return (name, ecosystem) pairs from a dependency file, or [] for other files."""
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
        print(f"[{f['severity']}] {f['where']}: {f['reason']}")
        if "fix" in f:
            if f["fix"]["url"]:
                print(f"        revoke at: {f['fix']['url']}")
            print(f"        {f['fix']['steps']}")
    blocks = sum(f["severity"] == "BLOCK" for f in findings)
    print(f"\n{len(findings)} problem(s), {blocks} blocking")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="warden", description="Security guard for AI-written commits")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan files")
    scan.add_argument("files", nargs="+")
    args = parser.parse_args(argv)

    findings, deps = [], []
    for path in args.files:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue  # binary file (image, zip...), nothing to read
        findings += leaks.scan_text(text, path)
        deps += dependencies_in(path, text)
    findings += packages.check_packages(deps)
    print_report(findings)
    # exit code 1 tells git to stop the commit
    return 1 if any(f["severity"] == "BLOCK" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
