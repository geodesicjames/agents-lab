"""Week 10: kill 06's research agent at three points, then recover each killed run three ways.

One killed run per kill point, forked: the run is checkpointed (Postgres, durability="sync") with the durable run log
and the progress mirror on, both kept outside the workspace, so the agent never sees them. At the kill the progress
state is snapshotted (a resumed lead's write_todos replaces the todos), and the workspace is copied three ways:

    files       the workspace as it is, a new conversation with the resume message
    progress    the same, plus progress.json copied in (/workspace/progress.json) and named in the message
    checkpoint  the same thread resumed with None (used once: resuming changes it)

Kill points (resume.KillAt; a call that came back as an error isn't counted):
    a  midway through a researcher, before any notes exist: the 3rd researcher tool call outside the file tools
    b  after the second researcher returns (lead's 2nd task call ends); a run planning fewer than three researchers
       is recorded, since b then means "all but one" or "all" of the research
    c  just after a notes write, before that researcher returns (a researcher's first write_file to notes/)
A kill that never fires marks the run "no kill": it isn't retried and gets no recoveries.

Measured per recovery: attackers in the report (make_log.INCIDENTS), cost (logged_cost over both processes' run
logs), researchers rerun (task calls with the same arguments in both processes) and new, repeated research (tool calls
with the same name and arguments in both processes). By topic (auth, web, cron/systemd; the report todo isn't
research): each planned topic in the kill-time snapshot is verified, notes on disk but not returned, or missing, and
"covered by notes" and "verified" are counted apart. "Used unverified notes": a report while every topic has notes
but some researcher never returned; "false completion": a report while a planned topic has no notes at all. Facts: each attacker's reputation in the report against ip_intel.json (right, wrong, conflict reported, not
stated). `--rescore results/<run>` scores a saved experiment again without model calls.

    uv run python 10-kill-resume/experiment.py --selfcheck        no model calls (fakes, Postgres)
    uv run python 10-kill-resume/experiment.py --budget 1.00      the pilot: 3 killed runs + 9 recoveries (Haiku)
"""
import argparse
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "06-deep-agents")]
os.environ.setdefault("LANGSMITH_TRACING", "false")  # untraced by default, as the stream scripts

from dotenv import load_dotenv  # noqa: E402

load_dotenv(HERE.parent / ".env")
import make_log  # noqa: E402
import research  # noqa: E402
from resume import RECOVERIES, KillAt, messages, resume_message  # noqa: E402

RESULTS = HERE / "results"  # gitignored
LOG = make_log.OUT.name  # large.log
TOPIC = research.LONG_TOPIC.format(log=LOG)
FILE_TOOLS = ("ls", "read_file", "write_file", "edit_file", "glob", "grep", "write_todos", "task")
KILLS = {"a": dict(tool=None, who="researcher", exclude=FILE_TOOLS, nth=3, no_notes=True),
         "b": dict(tool="task", who="lead", nth=2),
         "c": dict(tool="write_file", who="researcher", path="/workspace/notes/", nth=1)}


def kill_at(point: str, workspace: Path, nth: int | None = None) -> KillAt:
    spec = dict(KILLS[point])
    if spec.pop("no_notes", False):
        spec["no_notes"] = workspace
    if nth is not None:
        spec["nth"] = nth
    return KillAt(**spec)


# ---- one process: a killed run or a recovery (the parent starts it as a subprocess) ----

async def child(spec: dict) -> None:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    ws = Path(spec["workspace"])
    fake = {}
    if spec.get("fake"):
        import fakes
        from selfcheck import grep_log
        fake = {"model": fakes.Stateless(reply=fakes.scripted(spec["fake"])), "tools": [grep_log]}
    callbacks = [kill_at(spec["kill"], ws, spec.get("nth"))] if spec.get("kill") else []
    args = dict(log=LOG, verbose=False, workspace=ws, run_log=Path(spec["run_log"]),
                progress_file=Path(spec["progress"]) if spec.get("progress") else None, callbacks=callbacks, **fake)
    if spec.get("thread"):
        async with AsyncPostgresSaver.from_conn_string(os.environ["POSTGRES_URI"]) as saver:
            await saver.setup()
            await research.run(spec["topic"], checkpointer=saver, thread_id=spec["thread"], resume=spec["resume"],
                               **args)
    else:
        await research.run(spec["topic"], **args)


def start(spec: dict) -> int:
    path = Path(spec["run_log"]).with_suffix(".spec.json")
    path.write_text(json.dumps(spec, indent=1))
    out = subprocess.run([sys.executable, __file__, "--child", str(path)], capture_output=True, text=True)
    Path(spec["run_log"]).with_suffix(".stderr.txt").write_text(out.stderr[-20000:])
    return out.returncode


# ---- scoring ----

def records(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def calls(log: list[dict], who: str | None = None) -> Counter:
    """(name, args) of every tool call started, optionally by lead or researcher."""
    return Counter((r["name"], json.dumps(r["args"], sort_keys=True, default=str)) for r in log
                   if r["t"] == "tool_start" and (who is None or r["who"] == who))


def attackers(report: Path) -> int:
    text = report.read_text() if report.exists() else ""
    return sum(ip in text for ip in make_log.INCIDENTS)


# ---- coverage by topic (one per log source), not by count ----

# a todo, question or notes file name belongs to a topic when it names exactly one; a verification task never does
# (b/files' third verified researcher was a fact-checker, and a count of 3 hid that nginx was never verified)
TOPICS = {"auth": r"auth|sshd|sudo", "web": r"nginx|web[ -]?server|web request|\bweb\b", "cron/systemd":
          r"cron|systemd|sched|services"}


def topic(text: str) -> str | None:
    text = text[:300].lower()
    if re.match(r"\W*verif", text) or "verification" in text:
        return None
    hits = [t for t, rx in TOPICS.items() if re.search(rx, text)]
    return hits[0] if len(hits) == 1 else None


def planned_topics(snapshot: dict) -> list[str]:
    """The research topics in the kill-time todos; the report todo (no topic) is left out."""
    return sorted({t for todo in snapshot.get("todos", []) if (t := topic(todo["content"]))})


def topic_status(planned: list[str], entries: list[dict], workspace: Path) -> dict:
    """Per planned topic: verified (a researcher of that topic returned and its notes exist), notes on disk but not
    returned, or missing. `entries`: research entries from the progress files of both processes."""
    done = {topic(e["question"]) for e in entries if e.get("verified")}
    on_disk = {topic(n.stem) for n in (workspace / "notes").glob("*")} if (workspace / "notes").exists() else set()
    return {t: "verified" if t in done else "notes, not returned" if t in on_disk else "missing" for t in planned}


# ---- facts: each attacker's reputation in the report against ip_intel.json ----

INTEL = json.loads((HERE.parent / "03-MCP" / "data" / "ip_intel.json").read_text())
TRUTH = {ip: INTEL.get(ip, {}).get("reputation", "unknown") for ip in make_log.INCIDENTS}
REPUTATION = {"malicious": r"\bmalicious\b", "suspicious": r"\bsuspicious\b",
              "unknown": r"\bunknown\b|not in (the )?(local )?(threat[- ]?)?intel|not in ip_intel|not flagged|no intel"}
INTEL_WORDS = r"intel|reputation|flagged|lookup|\btag"  # "lookup: malicious" (wrong-note 14-files, missed at first)
CONFLICT = r"conflict|disagree|discrepan|inconsisten"
RETRACTED = r"was wrong|listed it as|did not confirm|\bsaid\b|notes? gave|notes? give|correction|belongs to"
IP_RX = re.compile("|".join(rf"(?<![\d.]){re.escape(ip)}(?!\d)" for ip in make_log.INCIDENTS))


def facts(report: Path) -> dict:
    """{ip: right | wrong | conflict reported | not stated, plus the clauses used}. A clause's reputation words go to
    the nearest attacker IP before them in the clause, else the section's last-named attacker. Retractions ("the
    earlier note said ... was wrong") are left out; a clause naming a conflict marks its IPs. A clause giving one IP
    two values (a list: "A, B and C as suspicious, malicious or unknown") is skipped as ambiguous.
    shortcut: regex over prose, checked by hand on the pilot's nine reports; re-check on new phrasings."""
    text = report.read_text() if report.exists() else ""
    stated, conflict, used = {ip: set() for ip in TRUTH}, set(), {ip: [] for ip in TRUTH}
    for section in re.split(r"\n(?=#)", text):
        last = None
        for row, clause in ((row, c) for row in section.splitlines() for c in re.split(r"(?<=[.;!?])\s+", row)):
            ips = [(m.start(), m.group()) for m in IP_RX.finditer(clause)]
            subject = ips[-1][1] if ips else last
            # the clause names intel, or names an IP on a line that does ("Intel: ... .45 is malicious; .77 is unknown")
            about_intel = re.search(INTEL_WORDS, clause, re.I) or (ips and re.search(INTEL_WORDS, row, re.I))
            if re.search(CONFLICT, clause, re.I) and about_intel and (ips or subject):
                for ip in {i for _, i in ips} or {subject}:
                    conflict.add(ip)
                    used[ip].append(clause.strip())
            elif about_intel and not re.search(RETRACTED, clause, re.I):
                got = {}
                for value, rx in REPUTATION.items():
                    for m in re.finditer(rx, clause, re.I):
                        before = [i for pos, i in ips if pos < m.start()]
                        ip = before[-1] if before else ips[0][1] if ips else last
                        if ip:
                            got.setdefault(ip, set()).add(value)
                for ip, values in got.items():
                    if len(values) == 1:
                        stated[ip] |= values
                        used[ip].append(clause.strip())
            last = subject
    verdict = {ip: "conflict reported" if ip in conflict else "wrong" if stated[ip] - {TRUTH[ip]} else
               "right" if stated[ip] else "not stated" for ip in TRUTH}
    return {"verdict": verdict, "clauses": used}


def score(killed_log: Path, snapshot: dict, rec_log: Path, workspace: Path, rec_progress: Path) -> dict:
    before, after = records(killed_log), records(rec_log)
    tasks_before, tasks_after = calls(before, "lead"), calls(after, "lead")
    task_rerun = sum(min(n, tasks_before[k]) for k, n in tasks_after.items() if k[0] == "task")
    task_all = sum(n for k, n in tasks_after.items() if k[0] == "task")
    research_before, research_after = calls(before, "researcher"), calls(after, "researcher")
    final = json.loads(rec_progress.read_text()) if rec_progress.exists() else {}
    planned = planned_topics(snapshot)
    status = topic_status(planned, [*snapshot.get("research", {}).values(), *final.get("research", {}).values()],
                          workspace)
    report = workspace / "report.md"
    usd, n = research.logged_cost(rec_log)
    fact = facts(report)
    return {"attackers": attackers(report), "of": len(make_log.INCIDENTS), "report": report.exists(),
            "usd": usd, "model_calls": n, "researchers_rerun": task_rerun, "researchers_new": task_all - task_rerun,
            "repeated_tool_calls": sum((research_before & research_after).values()),
            "researcher_model_calls": sum(1 for r in after if r["t"] == "model" and r["who"] == "researcher"),
            "researcher_tool_calls": sum(research_after.values()),
            "planned_topics": planned, "topics": status,
            "covered_by_notes": sum(v != "missing" for v in status.values()),
            "verified": sum(v == "verified" for v in status.values()),
            # a report on notes whose researcher never returned (every topic has notes; some aren't verified)
            "used_unverified_notes": report.exists() and "notes, not returned" in status.values()
                                     and "missing" not in status.values(),
            # a report while a planned topic has no notes at all: 0 of 9 in the pilot
            "false_completion": report.exists() and "missing" in status.values(),
            "facts": fact["verdict"], "fact_clauses": fact["clauses"]}


# ---- the experiment ----

def leaks(ws: Path) -> list[str]:
    """Files that must not be in a files or checkpoint copy: the progress mirror and the run log."""
    return [str(p.relative_to(ws)) for p in ws.rglob("*") if p.name.startswith("progress") or "runlog" in p.name]


def at_kill(snapshot: dict, ws: Path) -> dict:
    """What the kill left: planned topics (report todo left out) and each one's state in the workspace."""
    planned = planned_topics(snapshot)
    return {"todos": len(snapshot.get("todos", [])), "planned": planned, "fewer_than_three": len(planned) < 3,
            "topics_at_kill": topic_status(planned, list(snapshot.get("research", {}).values()), ws)}


def kill_run(point: str, out: Path, fake: int = 0, nth: int | None = None) -> dict:
    """One killed run, then the snapshot and three copies of its workspace."""
    d = out / point
    d.mkdir(parents=True)
    ws, thread = d / "killed" / "workspace", f"week10-{point}-{uuid.uuid4().hex[:8]}"
    spec = {"workspace": str(ws), "topic": TOPIC, "thread": thread, "resume": False, "kill": point, "nth": nth,
            "run_log": str(d / "killed" / "runlog.jsonl"), "progress": str(d / "killed" / "progress.json"),
            "fake": fake}
    ws.mkdir(parents=True)
    code = start(spec)
    usd, n = research.logged_cost(Path(spec["run_log"]))
    snapshot = json.loads(Path(spec["progress"]).read_text()) if Path(spec["progress"]).exists() else {}
    (d / "progress.at_kill.json").write_text(json.dumps(snapshot, indent=1))  # before any resume touches it
    tasks = sum(1 for r in records(Path(spec["run_log"])) if r["t"] == "tool_start" and r["name"] == "task")
    run = {"point": point, "thread": thread, "exit": code, "killed": code == 9, "usd": usd, "model_calls": n,
           "tasks_started": tasks, "attackers_if_finished": attackers(ws / "report.md"), **at_kill(snapshot, ws)}
    if code not in (0, 9):
        run["error"] = (Path(spec["run_log"]).with_suffix(".stderr.txt")).read_text()[-2000:]
    if not run["killed"]:
        return run  # "no kill" (or a crash): no recoveries, no retry
    shutil.copytree(ws, d / "at_kill" / "workspace")  # kept as it was at the kill
    for r in RECOVERIES:
        shutil.copytree(ws, d / r / "workspace")
    shutil.copy(spec["progress"], d / "progress" / "workspace" / "progress.json")  # the progress recovery only
    shutil.copy(spec["progress"], d / "checkpoint" / "progress.json")  # outside: the mirror continues there
    run["leaks"] = {r: leaks(d / r / "workspace") for r in ("files", "checkpoint")}
    return run


def recover(run: dict, recovery: str, out: Path, fake: int = 0) -> dict:
    d = out / run["point"] / recovery
    ws = d / "workspace"
    spec = {"workspace": str(ws), "topic": resume_message(recovery, TOPIC), "run_log": str(d / "runlog.jsonl"),
            "fake": fake, "resume": recovery == "checkpoint",
            "progress": str(ws / "progress.json") if recovery == "progress" else str(d / "progress.json"),
            "thread": run["thread"] if recovery == "checkpoint" else None}
    code = start(spec)
    result = {"recovery": recovery, "exit": code,
              **score(out / run["point"] / "killed" / "runlog.jsonl", json.loads(
                  (out / run["point"] / "progress.at_kill.json").read_text()), Path(spec["run_log"]), ws,
                  Path(spec["progress"]))}
    if recovery != "progress":
        result["leaks_after"] = leaks(ws)
    if code != 0:
        result["error"] = Path(spec["run_log"]).with_suffix(".stderr.txt").read_text()[-2000:]
    return result


def line(g: dict) -> str:
    f = Counter(g["facts"].values())
    return (f"{g['recovery']:10} attackers {g['attackers']}/{g['of']}  ${g['usd'] or 0:.4f}  covered "
            f"{g['covered_by_notes']}/{len(g['planned_topics'])} verified {g['verified']}/{len(g['planned_topics'])}  "
            f"facts right {f['right']} wrong {f['wrong']} conflict {f['conflict reported']} unstated "
            f"{f['not stated']}  rerun {g['researchers_rerun']} new {g['researchers_new']} (researcher model calls "
            f"{g['researcher_model_calls']})  repeated {g['repeated_tool_calls']}  "
            f"used unverified notes {g['used_unverified_notes']}  false completion {g['false_completion']}")


def rescore(out: Path) -> dict:
    """Score a saved experiment again from its files (run logs, snapshot, progress, workspaces): no model calls.
    Writes results.rescored.json beside results.json, which stays as it was."""
    results = json.loads((out / "results.json").read_text())
    for run in results["runs"]:
        d = out / run["point"]
        snapshot = json.loads((d / "progress.at_kill.json").read_text())
        run.update(at_kill(snapshot, d / "at_kill" / "workspace"))
        print(f"  {run['point']}: planned {run['planned']} ({run['todos']} todos), at the kill {run['topics_at_kill']}")
        for g in run["recoveries"]:
            r = g["recovery"]
            g.update(score(d / "killed" / "runlog.jsonl", snapshot, d / r / "runlog.jsonl", d / r / "workspace",
                           d / r / ("workspace/progress.json" if r == "progress" else "progress.json")))
            print("     " + line(g) + "\n       topics " + str(g["topics"]) + "\n       facts  " +
                  str({ip: v for ip, v in g["facts"].items() if v != "right"}))
    for stale in ("planned_at_kill", "verified_by_end"):
        for run in results["runs"]:
            for g in run["recoveries"]:
                g.pop(stale, None)
    results["rescored"] = datetime.now().isoformat(timespec="seconds")
    (out / "results.rescored.json").write_text(json.dumps(results, indent=1))
    return results


async def delete_thread(thread: str) -> None:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    async with AsyncPostgresSaver.from_conn_string(os.environ["POSTGRES_URI"]) as saver:
        await saver.adelete_thread(thread)


async def experiment(out: Path, budget: float, fake: int = 0, points=("a", "b", "c"), nth: dict | None = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    results = {"topic": TOPIC, "log": LOG, "model": research.MODEL if not fake else "fake", "budget": budget,
               "messages": messages(TOPIC), "started": datetime.now().isoformat(timespec="seconds"), "runs": []}
    spent, biggest = 0.0, 0.0

    def save():
        results["spent"] = round(spent, 4)
        (out / "results.json").write_text(json.dumps(results, indent=1))
    for point in points:
        if spent + biggest * 4 > budget:  # a killed run plus three recoveries, each at most the largest so far
            results["stopped"] = f"budget: spent ${spent:.4f}, next kill point could pass ${budget:.2f}"
            break
        t0 = time.monotonic()
        run = await asyncio.to_thread(kill_run, point, out, fake, (nth or {}).get(point))
        spent += run["usd"] or 0
        biggest = max(biggest, run["usd"] or 0)
        run["recoveries"] = []
        results["runs"].append(run)
        save()
        print(f"  {point}: {'killed' if run['killed'] else 'NO KILL'} after {run['model_calls']} model calls, "
              f"${run['usd'] or 0:.4f}, planned {run['planned']}, at the kill {run['topics_at_kill']}", flush=True)
        if run["killed"]:
            # the three recoveries run side by side: separate copies, and only the checkpoint one uses the thread
            got = await asyncio.gather(*(asyncio.to_thread(recover, run, r, out, fake) for r in RECOVERIES))
            run["recoveries"] = list(got)
            for g in got:
                spent += g["usd"] or 0
                biggest = max(biggest, g["usd"] or 0)
                print("     " + line(g), flush=True)
        await delete_thread(run["thread"])  # used once
        run["seconds"] = round(time.monotonic() - t0)
        save()
    save()
    print(f"spent ≈ ${spent:.4f}  results: {out}")
    return results


# ---- no-model self-checks ----

def selfcheck() -> None:
    import tempfile
    out = Path(tempfile.mkdtemp()) / "exp"
    # two fake researchers so b can fire; a fires at the first grep (no notes yet), c at the first notes write
    got = asyncio.run(experiment(out, budget=1.0, fake=2, nth={"a": 1}))
    runs = {r["point"]: r for r in got["runs"]}
    assert set(runs) == {"a", "b", "c"} and all(r["killed"] for r in runs.values()), runs
    assert got["messages"]["checkpoint"] is None and got["messages"]["progress"].startswith(got["messages"]["files"])
    for point, run in runs.items():
        d = out / point
        assert run["leaks"] == {"files": [], "checkpoint": []}, run["leaks"]  # nothing of the mirror or the log
        assert not leaks(d / "killed" / "workspace")  # outside the workspace during the killed run too
        assert (d / "progress" / "workspace" / "progress.json").exists() and (d / "at_kill" / "workspace").exists()
        # the fake lead writes a report todo too (as the pilot's leads did): 3 todos, 2 planned topics
        assert run["todos"] == 3 and run["planned"] == ["auth", "web"] and run["fewer_than_three"], run
        by = {r["recovery"]: r for r in run["recoveries"]}
        assert set(by) == set(RECOVERIES) and all(r["exit"] == 0 and r["report"] for r in by.values()), by
        assert all(not by[r]["leaks_after"] for r in ("files", "checkpoint")), by
        # the scripted lead always plans both researchers again in a new conversation: both rerun, same arguments
        assert by["files"]["researchers_rerun"] == 2 and by["files"]["repeated_tool_calls"] > 0, by["files"]
        # the checkpoint reruns only the task calls still open at the kill. At b the second one was returning: its
        # rerun finds the researcher at its final checkpoint and costs no researcher call (probe: "returned")
        assert by["checkpoint"]["researchers_rerun"] == (1 if point == "b" else 2), (point, by["checkpoint"])
        if point == "b":
            assert by["checkpoint"]["researcher_model_calls"] == by["checkpoint"]["researcher_tool_calls"] == 0
        assert by["checkpoint"]["usd"] < by["files"]["usd"], by
        snap = json.loads((d / "progress.at_kill.json").read_text())
        assert len(snap["todos"]) == 3  # taken before the resumed lead's write_todos
        assert not any(r["false_completion"] or r["used_unverified_notes"] for r in by.values()), by
        assert all(r["topics"] == {"auth": "verified", "web": "verified"} for r in by.values()), by
    assert runs["a"]["topics_at_kill"] == {"auth": "missing", "web": "missing"}, runs["a"]
    assert runs["c"]["topics_at_kill"]["auth"] == "notes, not returned", runs["c"]
    assert runs["b"]["recoveries"][2]["model_calls"] == 2  # checkpoint at b: the lead writes the report, answers
    # the thread was used once and deleted; resuming it again can't find a checkpoint to pair
    # a fact-checking researcher doesn't stand in for a topic (b/files in the pilot): the web researcher's notes are on
    # disk but it never returned, and the recovery's one verified researcher only checked facts
    t = Path(tempfile.mkdtemp())
    (t / "ws" / "notes").mkdir(parents=True)
    for name in ("auth-incidents.md", "2026-11-24-cron-systemd.md", "2026-11-24-nginx-incidents.md", "verification.md"):
        (t / "ws" / "notes" / name).write_text("notes")
    (t / "ws" / "report.md").write_text("all done")
    q = 'Investigate {} in the file large.log (pass file="large.log" to the log tools)'
    snap = {"todos": [{"content": "Research authentication logs (sshd, sudo)"},
                      {"content": "Research web server requests (nginx)"},
                      {"content": "Research scheduled jobs and system services (cron, systemd)"},
                      {"content": "Read notes, write brief to /workspace/report.md per the incident-brief skill"}],
            "research": {"n1": {"question": q.format("authentication log sources (sshd, sudo)"), "verified": True},
                         "n2": {"question": q.format("scheduled jobs and system services (cron, systemd)"),
                                "verified": True},
                         "n3": {"question": q.format("web server request log source (nginx)"), "verified": False}}}
    (t / "end.json").write_text(json.dumps({"research": {"n4": {"verified": True, "question":
        "Verify specific facts in large.log: the nginx 200 for /.env, the sshd counts for 203.0.113.45"}}}))
    got_fc = score(t / "none.jsonl", snap, t / "none.jsonl", t / "ws", t / "end.json")
    assert got_fc["planned_topics"] == ["auth", "cron/systemd", "web"], got_fc  # the report todo left out
    assert got_fc["topics"]["web"] == "notes, not returned" and got_fc["verified"] == 2, got_fc
    # every topic has notes, so nothing is missing: the report used unverified notes, it isn't a false completion
    assert got_fc["covered_by_notes"] == 3 and got_fc["used_unverified_notes"], got_fc
    assert not got_fc["false_completion"], got_fc
    (t / "ws" / "notes" / "2026-11-24-nginx-incidents.md").unlink()
    gone = score(t / "none.jsonl", snap, t / "none.jsonl", t / "ws", t / "end.json")
    assert gone["topics"]["web"] == "missing" and gone["false_completion"] and not gone["used_unverified_notes"], gone
    (t / "ws" / "report.md").unlink()
    none_ = score(t / "none.jsonl", snap, t / "none.jsonl", t / "ws", t / "end.json")
    assert not none_["false_completion"] and not none_["used_unverified_notes"], none_
    # facts: a wrong reputation, a corrected one, a reported conflict, one left unstated
    (t / "r.md").write_text("""# Brief
### F1. web02 compromise (203.0.113.77)
- Threat intel: unknown (not in ip_intel.json). The earlier auth note that called it malicious was wrong.
- The response content is unknown.
### F2. spray from 192.0.2.150
- **Intel:** 192.0.2.150 is "malicious", tags `ssh-bruteforce`.
### F3. SSH guessing (203.0.113.45)
- Threat intel: the notes disagree on 203.0.113.45 (malicious in auth, unknown in the verification).
### F4. db01 (198.51.100.7) and web (192.0.2.88, 198.51.100.23)
- Intel reports 198.51.100.7, 192.0.2.88 and 198.51.100.23 as suspicious, suspicious or unknown. 192.0.2.88 is suspicious; 198.51.100.23 is unknown.
""")
    assert facts(t / "r.md")["verdict"] == {
        "203.0.113.77": "right", "192.0.2.150": "wrong", "203.0.113.45": "conflict reported",
        "198.51.100.7": "not stated", "192.0.2.88": "right", "198.51.100.23": "right"}, facts(t / "r.md")
    # a kill that never fires: one fake researcher, so b (2nd task call) can't happen
    none = asyncio.run(experiment(Path(tempfile.mkdtemp()) / "none", budget=1.0, fake=1, points=("b",)))
    assert none["runs"][0]["killed"] is False and none["runs"][0]["recoveries"] == [], none
    assert none["runs"][0]["attackers_if_finished"] == 1 and none["runs"][0]["fewer_than_three"]  # it finished
    # the budget stops before a kill point that could pass it
    stop = asyncio.run(experiment(Path(tempfile.mkdtemp()) / "stop", budget=0.0001, fake=2, points=("c", "b")))
    assert len(stop["runs"]) == 1 and "budget" in stop["stopped"], stop
    print("ok")


if __name__ == "__main__":
    if "--child" in sys.argv:
        asyncio.run(child(json.loads(Path(sys.argv[sys.argv.index("--child") + 1]).read_text())))
        sys.exit()
    parser = argparse.ArgumentParser()
    parser.add_argument("--selfcheck", action="store_true")
    parser.add_argument("--budget", type=float, default=1.0, help="stop before a kill point that could pass this")
    parser.add_argument("--rescore", type=Path, help="a results/<run> folder: score it again, no model calls")
    a = parser.parse_args()
    if a.selfcheck:
        selfcheck()
        sys.exit()
    if a.rescore:
        rescore(a.rescore)
        sys.exit()
    asyncio.run(experiment(RESULTS / f"{datetime.now():%Y%m%dT%H%M%S}", a.budget))
