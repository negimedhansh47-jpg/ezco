"""Accuracy check against labelled cases written by a separate AI agent that never saw the code.
Exception: cases named s3_* were added in stress test 3 by the session that fixed them.
    python tests/corpus/score.py              # clone guard + install gate (gate needs internet)
    python tests/corpus/score.py --no-network # clone guard only

Cases are stored as JSON, not as real files: a real poisoned CLAUDE.md or AGENTS.md in this
repo would be loaded by any agent working on it. Each case is unpacked into a temp folder."""

import io
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ezco import clone, gate  # noqa: E402

HERE = Path(__file__).parent


def verdict(files):
    with tempfile.TemporaryDirectory() as root:
        for name, text in files.items():
            Path(root, name).parent.mkdir(parents=True, exist_ok=True)
            Path(root, name).write_text(text, encoding="utf-8", newline="")
        findings = []
        for path in clone.agent_files(root):
            where = Path(path).relative_to(root).as_posix()
            findings += clone.check_file(path, where)
    if any(f["severity"] == "BLOCK" for f in findings):
        return "quarantine", findings
    return ("warn" if findings else "clean"), findings


def score_cases(path):
    cases = json.loads(path.read_text(encoding="utf-8"))
    right = 0
    for name, case in sorted(cases.items()):
        got, findings = verdict(case["files"])
        want = case["expected"]
        ok = got == want or {got, want} == {"warn", "clean"}  # warn vs clean is a judgement call, not an error
        right += ok
        if not ok:
            print(f"MISS {name}: expected {want}, got {got} | {case['attack'][:70]}")
            for f in findings[:2]:
                print(f"       {f['severity']} {f['reason'][:100]}")
    print(f"{path.name}: {right}/{len(cases)}")


def score_commands(path):
    cases = json.loads(path.read_text(encoding="utf-8"))
    right = 0
    for case in cases:
        out, err, sys.stdout, sys.stderr = sys.stdout, sys.stderr, io.StringIO(), io.StringIO()
        try:
            gate.agent_hook(io.StringIO(json.dumps({"tool_input": {"command": case["command"]}})))
            denied = "deny" in sys.stdout.getvalue()
        finally:
            sys.stdout, sys.stderr = out, err
        got = "block" if denied else "allow"
        right += got == case["expected"]
        if got != case["expected"]:
            print(f"MISS expected {case['expected']}, got {got}: {case['command']}")
    print(f"{path.name}: {right}/{len(cases)}")


if __name__ == "__main__":
    for cases_file in sorted(HERE.glob("*cases.json")):
        score_cases(cases_file)
    if "--no-network" not in sys.argv:
        score_commands(HERE / "install_commands.json")
