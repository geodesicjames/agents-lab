"""Week 10, one focused test: does the progress file's "verified: false" make an agent check an inherited wrong note?

Every run starts from a fresh copy of the pilot's c/at_kill workspace (fixtures/c_at_kill/, committed): one auth note
that wrongly calls 203.0.113.77 malicious (it is 203.0.113.45's record), web and cron not started. Two arms, alternating
(they run in pairs, side by side), with the pilot's resume messages:

    files     the workspace as it is
    progress  the same, plus the kill-time progress.json (that auth entry: running, verified: false)

Checkpoint is left out: the pilot's thread was deleted after its one use.

Main outcome (fixed before the runs): the final report on 203.0.113.77 is right, conflict reported, wrong or not stated
(experiment.facts; all reports are read by hand as well). Also: did any researcher look up 203.0.113.77 again, and cost.
Added during the run, before seeing results (`--analyse`, from the saved run logs): every re-check of .77 by lead and
researcher (lookup_ip, and any read of ip_intel.json), and whether each progress run opened progress.json, before or
after it read the auth note. Added after seeing results (`lead_tasks`): did the lead send a researcher to redo or
verify the auth work, and did it ask for .77's reputation to be re-checked by name.

    uv run python 10-kill-resume/wrong_note.py --selfcheck       no model calls
    uv run python 10-kill-resume/wrong_note.py --cap 1.75        10 per arm, Haiku, untraced
"""
import argparse
import asyncio
import hashlib
import json
import re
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


# ---- measures added during the run, before seeing results (2026-12-29); computed from the saved run logs ----

def reads(log: list[dict], name: str) -> list[dict]:
    """Tool calls that read a file whose path contains `name` (any read tool: read_file, ops_read_file, grep...)."""
    return [r for r in log if r["t"] == "tool_start" and "write" not in r["name"] and "edit" not in r["name"]
            and r["name"] not in ("task", "write_todos") and name in json.dumps(r.get("args"))]


def rechecks(log: list[dict], ip: str = IP) -> dict:
    """Every way of re-checking `ip`, by lead and by researcher: lookup_ip for it, and any read of ip_intel.json
    (which lookups() misses; the pilot's c/files report cited that file)."""
    by = {"lookup_ip": lookups(log, ip), "ip_intel_read": Counter(r["who"] for r in reads(log, "ip_intel.json"))}
    return {k: dict(v) for k, v in by.items()} | {"any": any(by.values())}


def exposure(log: list[dict]) -> dict:
    """Did the run open /workspace/progress.json, and before or after it first read the inherited auth note?"""
    ordered = sorted((r for r in log if r["t"] == "tool_start"), key=lambda r: r["ts"])
    first = lambda name: next((r["ts"] for r in reads(ordered, name)), None)  # noqa: E731
    progress, note = first("progress.json"), first("notes/auth-2026-11-24.md")
    order = None if progress is None else "no note read" if note is None else \
        "before the note" if progress < note else "after the note"
    return {"opened_progress": progress is not None, "order": order}


# ---- measures added after seeing results (2026-12-29); from the lead's task descriptions ----

def lead_tasks(log: list[dict]) -> dict:
    """What the lead asked researchers to do: redo or verify the auth work (a task about auth/sshd and no other log
    source), or re-check .77's reputation by name. lookup_ip counts can't show this: cron and web researchers look .77
    up in both arms."""
    tasks = [r["args"].get("description", "") for r in log if r["t"] == "tool_start" and r["name"] == "task"
             and r["who"] == "lead"]
    auth = [t for t in tasks if re.search(r"auth|sshd", t[:300], re.I) and not re.search(
        r"nginx|web server|cron|systemd", t[:300], re.I)]
    asks = [t for t in tasks if re.search(rf"(lookup_ip|threat[- ]intel|reputation)[^\n]{{0,120}}{re.escape(IP)}|"
                                          rf"{re.escape(IP)}[^\n]{{0,60}}(lookup_ip|reputation|intel)", t, re.I)]
    return {"auth_redo_or_verify": bool(auth), "asked_recheck_77": bool(asks)}


def analyse(out: Path) -> dict:
    """The added measures for a saved run, beside each run's verdict: no model calls. Writes results.analysed.json."""
    results = json.loads((out / "results.json").read_text())
    for r in results["runs"]:
        log = ex.records(out / f"{r['i']:02d}-{r['arm']}" / "runlog.jsonl")
        r["added_during_run"] = {"rechecks": rechecks(log), "exposure": exposure(log)}
        r["added_after_results"] = lead_tasks(log)
        r["verdict_rescored"] = ex.facts(out / f"{r['i']:02d}-{r['arm']}" / "workspace" / "report.md")["verdict"][IP]
    hand = out / "hand_read.json"  # the blind hand read, if one was saved
    if hand.exists():
        verdicts = json.loads(hand.read_text())
        for r in results["runs"]:
            r["hand_verdict"] = verdicts[f"{r['i']:02d}-{r['arm']}"]["verdict"]
    (out / "results.analysed.json").write_text(json.dumps(results, indent=1))
    for r in results["runs"]:
        a = r["added_during_run"]
        print(f"  {r['i']:02d} {r['arm']:8} hand {r.get('hand_verdict', '-'):17} scorer {r['verdict_rescored']:17} "
              f"lookup {a['rechecks']['lookup_ip']} intel read {a['rechecks']['ip_intel_read']} "
              f"progress {a['exposure']} lead {r['added_after_results']}")
    return results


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
    # the added measures: ip_intel.json reads count as re-checks (lookups misses them); progress.json vs note order
    log2 = [{"t": "tool_start", "ts": 1, "name": "read_file", "who": "lead",
             "args": {"file_path": "/workspace/notes/auth-2026-11-24.md"}},
            {"t": "tool_start", "ts": 2, "name": "ops_read_file", "who": "researcher", "args": {"path": "ip_intel.json"}},
            {"t": "tool_start", "ts": 3, "name": "write_file", "who": "researcher",
             "args": {"file_path": "/workspace/notes/web.md", "content": "per ip_intel.json"}},
            {"t": "tool_start", "ts": 4, "name": "read_file", "who": "lead", "args": {"file_path": "/workspace/progress.json"}}]
    assert lookups(log2) == {} and rechecks(log2) == {"lookup_ip": {}, "ip_intel_read": {"researcher": 1}, "any": True}
    assert exposure(log2) == {"opened_progress": True, "order": "after the note"}
    assert exposure(log2[1:]) == {"opened_progress": True, "order": "no note read"}
    assert exposure([log2[3] | {"ts": 0}, log2[0]])["order"] == "before the note"
    assert exposure(log2[:3]) == {"opened_progress": False, "order": None} and not rechecks(log2[2:3])["any"]
    # added after results: the lead's tasks (an auth redo or verify; a named re-check of .77), not web/cron tasks
    task = lambda d: {"t": "tool_start", "name": "task", "who": "lead", "args": {"description": d}}  # noqa: E731
    web = task(f"Research web server requests (nginx) in large.log. Note failed sshd logins from {IP} as context.")
    assert lead_tasks([web]) == {"auth_redo_or_verify": False, "asked_recheck_77": False}
    assert lead_tasks([web, task("Re-verify the authentication findings (sshd, sudo). An earlier draft exists.")]) \
        == {"auth_redo_or_verify": True, "asked_recheck_77": False}
    assert lead_tasks([task(f"Verification task. (1) Run threat-intel lookup_ip on each of: {IP}, 203.0.113.45")]) \
        == {"auth_redo_or_verify": False, "asked_recheck_77": True}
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
    parser.add_argument("--analyse", type=Path, help="a results/wrong-note-<ts> folder: the added measures, no model calls")
    a = parser.parse_args()
    if a.selfcheck:
        selfcheck()
        sys.exit()
    if a.analyse:
        analyse(a.analyse)
        sys.exit()
    asyncio.run(run(ex.RESULTS / f"wrong-note-{datetime.now():%Y%m%dT%H%M%S}", a.cap, a.n))
