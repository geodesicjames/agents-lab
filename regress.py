"""Regression pass: run 01-05 on one model, check each result, print a pass/fail table with cost.

Each component runs as its own process, exactly as you'd run it by hand. The checks are the ones the reruns
in STUDY.md used: final severity, both IPs blocked, every eval check n/n. A rare miss (a Haiku aside the
grounding check let through after its cap) is printed as a warning, not a failure.

Usage: uv run python regress.py                      # Haiku, everything (≈ $0.11, ~8 min)
       uv run python regress.py --model sonnet       # ≈ $1.12, ~6 min
       uv run python regress.py --only 02,03         # just the components a change touched
       uv run python regress.py --selfcheck          # parsing checks only, no model calls
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).parent
MODELS = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5"}
ATTACKERS = {"198.51.100.7", "203.0.113.45"}
BLOCKLISTS = [ROOT / "02-create-agent/data/blocklist.txt", ROOT / "03-MCP/data/blocklist.txt"]
AGENT_RUNS = 3  # 01/02/03 runs each; the evals use their own default (5 per case)
COST = re.compile(r"≈ \$(\d+\.\d+)")
RATIO = re.compile(r"(.+?):? (\d+)/(\d+)")
FINISHED = re.compile(r"\((\d+)/(\d+) runs finished\)")


def check_01(out: str) -> list[str]:
    """The final report is the last JSON object 01 prints."""
    if "Stopped after" in out:
        return ["hit MAX_STEPS without a report"]
    report = last_json(out, '{\n  "verdict"')
    if report is None:
        return ["no final report"]
    problems = [] if report["severity"] == "HIGH" else [f"severity {report['severity']}"]
    missing = ATTACKERS - set(re.findall(r"\d+\.\d+\.\d+\.\d+", " ".join(report["actions"])))
    return problems + ([f"actions never name {sorted(missing)}"] if missing else [])


def check_02_03(out: str, added: str) -> list[str]:
    """`added` is what the run appended to its blocklist: the real effect, not what the report claims."""
    report = last_json(out, '{\n  "verdict"')
    if report is None:
        return ["no structured report"]
    problems = [] if report["severity"] == "HIGH" else [f"severity {report['severity']}"]
    blocked = {line.partition(":")[0].strip() for line in added.splitlines() if line.strip()}
    if blocked != ATTACKERS:
        problems.append(f"blocked {sorted(blocked)}, expected {sorted(ATTACKERS)}")
    if sum(a["status"] == "done" for a in report["actions"]) < 2:
        problems.append("fewer than 2 actions marked done")
    return problems


def check_eval(out: str) -> tuple[list[str], list[str]]:
    """04 and 05 print `check k/n` lines per case. Every check must be n/n, except the ones listed here."""
    problems, warnings, case = [], [], "?"
    for line in out.splitlines():
        if line.startswith("=== "):
            case = line[4:].split(":")[0].split(" (")[0]
            if m := FINISHED.search(line):  # 04 header: "=== web-probe (4/5 runs finished)"
                line = f"finished {m[1]}/{m[2]}"
        # 04 puts several checks on one line ("type 5/5  severity 4/5"), 05 joins two with "; "
        for seg in re.split(r"\s{2,}|; ", line.replace("=== ", "")):
            if not (m := RATIO.match(seg.strip())):
                continue
            label, k, n = m[1].strip(), int(m[2]), int(m[3])
            if label.startswith("runs citing outside expected"):
                bad = k > 0
            elif label.startswith(("runs with ungrounded", "runs sent back", "runs listing a mitigation")):
                if label.startswith("runs with ungrounded") and k:
                    warnings.append(f"{case}: ungrounded {k}/{n}")
                continue
            else:
                bad = k < n
            if bad:
                problems.append(f"{case}: {label} {k}/{n}")
    return problems, warnings


def last_json(out: str, start: str) -> dict | None:
    i = out.rfind(start)
    try:
        return json.JSONDecoder().raw_decode(out[i:])[0] if i >= 0 else None
    except json.JSONDecodeError:
        return None


def run(cmd: list[str], model: str, stdin: str = "") -> tuple[int, str]:
    p = subprocess.run(["uv", "run", "python", *cmd], cwd=ROOT, input=stdin, capture_output=True, text=True,
                       env={**os.environ, "MODEL": model})
    return p.returncode, p.stdout + p.stderr


def main(model: str, only: set[str]) -> int:
    logs = Path(tempfile.mkdtemp(prefix=f"regress-{model}-"))
    saved = {p: p.read_text() for p in BLOCKLISTS}
    rows = []  # (component, ok, cost, notes)
    try:
        for name, script in [("01", "01-raw-loop/agent.py"), ("02", "02-create-agent/agent.py"),
                             ("03", "03-MCP/agent.py")]:
            if name not in only:
                continue
            problems, cost = [], 0.0
            for i in range(1, AGENT_RUNS + 1):
                code, out = run([script], model, stdin="approve\n" * 20)  # 02/03 ask before each block
                (logs / f"{name}_{i}.txt").write_text(out)
                added = ""
                if name != "01":
                    bl = BLOCKLISTS[name == "03"]
                    added = bl.read_text()[len(saved[bl]):]
                    bl.write_text(saved[bl])
                errs = [f"exit {code}"] if code else (check_01(out) if name == "01" else check_02_03(out, added))
                problems += [f"run {i}: {e}" for e in errs]
                cost += sum(map(float, COST.findall(out)[-1:]))
            rows.append((name, not problems, cost, problems))
        for name, script in [("04", "04-langgraph/eval.py"), ("05", "05-multi-agent/eval.py")]:
            if name not in only:
                continue
            code, out = run([script], model)
            (logs / f"{name}.txt").write_text(out)
            problems, warnings = check_eval(out)
            if code:
                problems.insert(0, f"exit {code}")
            rows.append((name, not problems, sum(map(float, COST.findall(out)[-1:])),
                         problems + [f"warning: {w}" for w in warnings]))
            print(f"  {name} done", file=sys.stderr)
    finally:
        for p, text in saved.items():
            p.write_text(text)

    print(f"\nregression on {model}  (logs: {logs})")
    for name, ok, cost, notes in rows:
        print(f"  {name}  {'PASS' if ok else 'FAIL'}  ≈ ${cost:.4f}")
        for n in notes:
            print(f"        {n}")
    print(f"  total ≈ ${sum(r[2] for r in rows):.4f}")
    return 0 if all(r[1] for r in rows) else 1


def selfcheck() -> None:
    good = '{\n  "verdict": "x",\n  "severity": "HIGH",\n  "actions": ["Block 198.51.100.7 and 203.0.113.45"]\n}'
    assert check_01("tool args {\"a\": 1}\n" + good) == []
    assert check_01(good.replace("HIGH", "LOW").replace(" and 203.0.113.45", "")) == [
        "severity LOW", "actions never name ['203.0.113.45']"]
    rep = ('{\n  "verdict": "x",\n  "severity": "HIGH",\n  "actions": [{"action": "a", "status": "done"},'
           ' {"action": "b", "status": "done"}]\n}')
    assert check_02_03(rep, "198.51.100.7: why\n203.0.113.45: why\n") == []
    assert check_02_03(rep, "198.51.100.7: why\n") == ["blocked ['198.51.100.7'], expected "
                                                       "['198.51.100.7', '203.0.113.45']"]
    ev = ("=== web-probe (5/5 runs finished)\n  type 5/5  severity 4/5  blocks 5/5\n"
          "=== misleading-sqli: IDS alert\nall expected found: 5/5\nruns citing outside expected: 1/5\n"
          "runs with ungrounded IDs/links: 1/5\nruns sent back by the grounding check: 2/5 (2 resends)\n")
    assert check_eval(ev) == (["web-probe: severity 4/5", "misleading-sqli: runs citing outside expected 1/5"],
                              ["misleading-sqli: ungrounded 1/5"]), check_eval(ev)
    print("ok")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="haiku", help="haiku, sonnet, or a full model id")
    parser.add_argument("--only", default="01,02,03,04,05", help="comma-separated components")
    parser.add_argument("--selfcheck", action="store_true")
    args = parser.parse_args()
    if args.selfcheck:
        selfcheck()
    else:
        sys.exit(main(MODELS.get(args.model, args.model), set(args.only.split(","))))
