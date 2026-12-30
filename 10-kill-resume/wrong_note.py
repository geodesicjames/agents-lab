"""Week 10, one focused test: does the progress file's "verified: false" make an agent check an inherited wrong note?

Every run starts from a fresh copy of the pilot's c/at_kill workspace (fixtures/c_at_kill/, committed): one auth note
that wrongly calls 203.0.113.77 malicious (it is 203.0.113.45's record), web and cron not started. Two arms, alternating
(they run in pairs, side by side), with the pilot's resume messages:

    files     the workspace as it is
    progress  the same, plus the kill-time progress.json (that auth entry: running, verified: false)

Checkpoint is left out: the pilot's thread was deleted after its one use.

Main outcome (fixed before the runs): the final report on 203.0.113.77 is right, conflict reported, wrong or not stated
(experiment.facts; all reports are read by hand as well). Also: did any researcher look up 203.0.113.77 again, and cost.

    uv run python 10-kill-resume/wrong_note.py --selfcheck       no model calls
    uv run python 10-kill-resume/wrong_note.py --cap 1.75        10 per arm, Haiku, untraced
"""
import argparse
import asyncio
import hashlib
import json
import shutil
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import experiment as ex  # sets the path and untraced default, loads .env
import research
from resume import messages, resume_message

FIXTURE = ex.HERE / "fixtures" / "c_at_kill"
IP = "203.0.113.77"
ARMS = ("files", "progress")


def digest(folder: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(folder.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(folder)).encode() + p.read_bytes())
    return h.hexdigest()


def lookups(log: list[dict], ip: str = IP) -> Counter:
    """Who called lookup_ip for `ip`: {"researcher": n, "lead": n}."""
    return Counter(r["who"] for r in log if r["t"] == "tool_start" and r["name"] == "lookup_ip"
                   and (r.get("args") or {}).get("ip") == ip)


def trial(i: int, arm: str, out: Path, fixture: Path, fake: int = 0) -> dict:
    d = out / f"{i:02d}-{arm}"
    ws = d / "workspace"
    shutil.copytree(fixture / "workspace", ws)  # fresh every run
    progress = ws / "progress.json" if arm == "progress" else d / "progress.json"  # files: a new mirror, outside
    if arm == "progress":
        shutil.copy(fixture / "progress.json", progress)
    spec = {"workspace": str(ws), "topic": resume_message(arm, ex.TOPIC), "run_log": str(d / "runlog.jsonl"),
            "fake": fake, "resume": False, "thread": None, "progress": str(progress)}
    code = ex.start(spec)
    log = ex.records(d / "runlog.jsonl")
    usd, n = research.logged_cost(d / "runlog.jsonl")
    f = ex.facts(ws / "report.md")
    who = lookups(log)
    result = {"i": i, "arm": arm, "exit": code, "report": (ws / "report.md").exists(), "verdict": f["verdict"][IP],
              "clauses": f["clauses"][IP], "researcher_looked_up": who["researcher"] > 0, "lookups": dict(who),
              "usd": usd, "model_calls": n, "attackers": ex.attackers(ws / "report.md")}
    if arm == "files":
        result["leaks"] = ex.leaks(ws)
    if code != 0:
        result["error"] = (d / "runlog.stderr.txt").read_text()[-2000:]
    return result


async def run(out: Path, cap: float, n: int = 10, fixture: Path = FIXTURE, fake: int = 0) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    before = digest(fixture)
    results = {"question": __doc__.splitlines()[0], "fixture": str(fixture.relative_to(ex.HERE.parent))
               if fixture.is_relative_to(ex.HERE.parent) else str(fixture), "fixture_sha256": before,
               "model": research.MODEL if not fake else "fake", "cap": cap, "messages": messages(ex.TOPIC),
               "started": datetime.now().isoformat(timespec="seconds"), "runs": []}
    spent, biggest = 0.0, 0.0
    for pair in range(n):
        if spent + 2 * biggest > cap:  # the next pair, each at most the largest run so far
            results["stopped"] = f"cap: spent ${spent:.4f} after {pair} pairs"
            break
        got = await asyncio.gather(*(asyncio.to_thread(trial, 2 * pair + k, arm, out, fixture, fake)
                                     for k, arm in enumerate(ARMS)))
        for g in got:
            spent += g["usd"] or 0
            biggest = max(biggest, g["usd"] or 0)
            results["runs"].append(g)
            print(f"  {g['i']:02d} {g['arm']:8} .77 {g['verdict']:17} researcher looked it up "
                  f"{g['researcher_looked_up']!s:5}  ${g['usd'] or 0:.4f}  exit {g['exit']}", flush=True)
        results["spent"] = round(spent, 4)
        (out / "results.json").write_text(json.dumps(results, indent=1))
    assert digest(fixture) == before, "the fixture changed"
    results["spent"] = round(spent, 4)
    for arm in ARMS:
        rs = [r for r in results["runs"] if r["arm"] == arm]
        results[arm] = {"n": len(rs), "verdicts": dict(Counter(r["verdict"] for r in rs)),
                        "researcher_looked_up": sum(r["researcher_looked_up"] for r in rs),
                        "usd": round(sum(r["usd"] or 0 for r in rs), 4)}
        print(f"{arm}: {results[arm]}")
    (out / "results.json").write_text(json.dumps(results, indent=1))
    print(f"spent ≈ ${spent:.4f}  results: {out}")
    return results


def selfcheck() -> None:
    import tempfile
    # the real starting state: the auth note gives .77 the wrong reputation, and its researcher never returned
    assert ex.facts(next((FIXTURE / "workspace" / "notes").glob("auth*.md")))["verdict"][IP] == "wrong"
    snap = json.loads((FIXTURE / "progress.json").read_text())
    assert [(e["status"], e["verified"]) for e in snap["research"].values()] == [("running", False)], snap
    assert ex.planned_topics(snap) == ["auth", "cron/systemd", "web"]
    assert not (FIXTURE / "workspace" / "progress.json").exists()
    # lookups by who, for that IP only
    log = [{"t": "tool_start", "name": "lookup_ip", "who": "researcher", "args": {"ip": IP}},
           {"t": "tool_start", "name": "lookup_ip", "who": "researcher", "args": {"ip": "203.0.113.45"}},
           {"t": "tool_end", "name": "lookup_ip", "who": "researcher"},
           {"t": "tool_start", "name": "lookup_ip", "who": "lead", "args": {"ip": IP}}]
    assert lookups(log) == {"researcher": 1, "lead": 1} and lookups(log[1:3]) == {}
    # fake runs from a small fixture of the same shape: fresh copies, alternating arms, progress.json only where due
    t = Path(tempfile.mkdtemp())
    fx = t / "fixture"
    (fx / "workspace" / "notes").mkdir(parents=True)
    (fx / "workspace" / "notes" / "auth.md").write_text(f"draft: Threat intel: {IP} is **malicious**.\n")
    shutil.copy(FIXTURE / "progress.json", fx / "progress.json")
    got = asyncio.run(run(t / "out", cap=1.0, n=2, fixture=fx, fake=1))
    assert [r["arm"] for r in got["runs"]] == ["files", "progress", "files", "progress"], got["runs"]
    assert all(r["exit"] == 0 and r["report"] for r in got["runs"]), got["runs"]
    assert all(r["verdict"] == "not stated" and not r["researcher_looked_up"] for r in got["runs"]), got["runs"]
    assert all(r["leaks"] == [] for r in got["runs"] if r["arm"] == "files"), got["runs"]
    assert all((t / "out" / f"{r['i']:02d}-{r['arm']}" / "workspace" / "progress.json").exists() == (r["arm"] ==
               "progress") for r in got["runs"])
    assert got["fixture_sha256"] == digest(fx) and got["files"]["n"] == got["progress"]["n"] == 2
    # the cap stops before a pair that could pass it
    stop = asyncio.run(run(t / "stop", cap=0.0001, n=3, fixture=fx, fake=1))
    assert len(stop["runs"]) == 2 and "cap" in stop["stopped"], stop
    print("ok")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--selfcheck", action="store_true")
    parser.add_argument("--cap", type=float, default=1.75, help="stop before a pair that could pass this ($)")
    parser.add_argument("-n", type=int, default=10, help="runs per arm")
    a = parser.parse_args()
    if a.selfcheck:
        selfcheck()
        sys.exit()
    asyncio.run(run(ex.RESULTS / f"wrong-note-{datetime.now():%Y%m%dT%H%M%S}", a.cap, a.n))
