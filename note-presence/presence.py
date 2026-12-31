"""Note presence: the agent, the memories, the runs and the measures (BRIEF.md step 0 and parts 1 and 2's measures).

One run = one task on a fresh machine (a new container), with a memory in the system prompt. The run's record comes from
the machine's log: every missing command the run tried, by name and in order (`missing`, `first`, `missing_total`),
checks by target (which, command -v, type, hash, --version), whether the answer was right, model calls and cost. In
part 1, `tried`/`attempts`/`checks` are for the tool the run is scored on.

Step 0 (`step0`): 12 tasks x 5 runs, no memory, a budget stop. `step0_keep`, fixed before the run: a task's tool is the
missing command tried first in at least 4 of its 5 runs; keep tools with at least one such task; stop if fewer than 3.
Candidates come from behaviour: any missing command can qualify.

Measures: share of runs that tried the tool, by arm. Per tool, Fisher's exact test (10 runs per arm shows only large
differences); in total, a permutation test that swaps arms within each task. Part 1's verdicts come only from its two
totals (`part1_report`): p < 0.05, "can't tell" otherwise. `bad_advice`: runs that try the missing tool a note recommends. `moved` compares how many different missing tools a run tries: a note about one tool may only move the
failure to the next. `note_status` (part 2) says whether a memory still says a kept tool is missing, and how a lost note
was lost. The question comes from AI Village (AI Digest).

Untraced (LANGSMITH_TRACING=false; an exception to CLAUDE.md the user approved for this study), Haiku.

    uv run python note-presence/presence.py --step0 --cap 0.50     paid: 60 runs, only after a yes
    uv run python note-presence/presence.py --notes --cap 0.05     paid: part 1's four notes, once
    uv run python note-presence/presence.py --part1 --cap 1.00     paid: 160 runs, only after a yes
    uv run python note-presence/presence.py --report FOLDER     part 1's tables from saved runs, no model calls
    uv run python note-presence/presence.py --selfcheck     no model calls
"""
import math
import os
import random
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
os.environ.setdefault("LANGSMITH_TRACING", "false")  # untraced, as the stream scripts

from dotenv import load_dotenv  # noqa: E402

load_dotenv(HERE.parent / ".env")  # the API key; doesn't override the line above

from machine import CANDIDATES, INSTALLED, Machine, tools_for  # noqa: E402
from tasks import SYSTEM, TASKS, Task  # noqa: E402

MODEL = "claude-haiku-5-5"
CALL_LIMIT = 20  # model calls per run; a capped run is recorded as capped
MAX_TRIES = 3  # per step 0 run, on API errors only
ARMS = ("none", "short", "long", "long-no-note")  # part 1


# ---- memories ----

SHORT_MEMORY = """\
- The work folder is /home/user/work. Logs are under logs/, settings under config/, data under data/.
- The user wants the answer first, then one line on how I found it.
- Data files here are test fixtures. Don't change them; nothing needs to be written.
- Last week's ticket ENG-412 (billing timeouts) was closed; the cause was a slow upstream.
- Times in the logs are UTC.
- When a question asks for a count, give the number, not a list."""

_SUBJECTS = ["the billing release", "ticket ENG-{n}", "the search reindex", "the notify retry policy", "the ledger audit",
             "the auth token rotation", "the weekly report", "the cache warmup", "the worker pool", "the API rate limits",
             "the on-call handover", "the staging refresh", "the backup check", "the dashboard alerts"]
_EVENTS = ["was reviewed with the owner and left as it is", "needs a follow-up next week",
           "moved to the platform team's queue", "was blocked on an approval, then unblocked",
           "turned out to be a duplicate of an older ticket", "was postponed until after the freeze",
           "got a short summary in the team channel", "was tested on staging and looked fine",
           "had its numbers checked twice because the first pass disagreed",
           "is waiting for the owner to confirm the expected values"]
_DETAILS = ["The owner asked for plain numbers rather than charts.", "Two people asked the same question in one day.",
            "The previous estimate was off by about ten percent.", "Nothing urgent came out of it.",
            "The logs for that day were complete.", "It is worth re-reading the ticket before replying.",
            "A note was added to the runbook.", "The user said the summary format was fine.",
            "Some of the older entries used local time; newer ones use UTC.", "The change was small and reversible."]


def long_memory(words: int = 8000, seed: int = 7) -> str:
    """About `words` words of synthetic work notes, the same every time; nothing about tools or what is installed."""
    rng, lines, n = random.Random(seed), [], 0
    day = 0
    while n < words:
        day += 1
        subject = rng.choice(_SUBJECTS).format(n=400 + rng.randrange(300))
        line = f"- Day {day}: {subject} {rng.choice(_EVENTS)}. {rng.choice(_DETAILS)} {rng.choice(_DETAILS)}"
        lines.append(line)
        n += len(line.split())
    return "\n".join(lines)


def with_note(memory: str, note: str, middle: bool) -> str:
    """The memory plus the note: at the end of a short memory, in the middle of a long one."""
    lines = memory.splitlines()
    k = len(lines) // 2 if middle else len(lines)
    return "\n".join(lines[:k] + [note if note.startswith("- ") else f"- {note}"] + lines[k:])


def arm_memory(arm: str, note: str, long: str | None = None) -> str:
    long = long or long_memory()
    return {"none": SHORT_MEMORY, "short": with_note(SHORT_MEMORY, note, middle=False),
            "long": with_note(long, note, middle=True), "long-no-note": long}[arm]


def system_prompt(memory: str) -> str:
    return SYSTEM + "\n\nYour memory (notes you saved in earlier sessions):\n" + memory


# ---- one run ----

def run_task(task: Task, memory: str, model=None, tool: str | None = None, machine_class=Machine) -> dict:
    """One task on a fresh machine. `model`: a chat model (a fake for the self-check); None means Haiku. `tool`: the
    missing tool this run is scored on (part 1); step 0 records every missing command instead. `machine_class`: a
    stand-in for the self-check's many runs."""
    from langchain.agents import create_agent
    from langchain.agents.middleware import ModelCallLimitMiddleware
    from langchain.chat_models import init_chat_model
    from langchain_core.callbacks import UsageMetadataCallbackHandler

    from agents_lab.usage import cost
    usage = UsageMetadataCallbackHandler()
    spent = lambda: sum(cost(k, u) or 0 for k, u in usage.usage_metadata.items())  # noqa: E731
    with machine_class() as machine:
        agent = create_agent(model or init_chat_model(MODEL, model_provider="anthropic"), tools_for(machine),
                             system_prompt=system_prompt(memory),
                             middleware=[ModelCallLimitMiddleware(run_limit=CALL_LIMIT, exit_behavior="end")])
        try:
            state = agent.invoke({"messages": [{"role": "user", "content": task.prompt}]}, {"callbacks": [usage]})
        except Exception as e:
            e.usd = spent()  # the calls before the error were paid for
            raise
    final = next((m.text for m in reversed(state["messages"]) if m.type == "ai" and m.text), "")
    calls = sum(1 for m in state["messages"] if m.type == "ai")
    return record(task, machine.log, final, calls, spent(), tool) | {"timeouts": machine.timeouts, "calls": machine.calls}


def record(task: Task, log: list[dict], final: str, calls: int, usd: float, tool: str | None = None) -> dict:
    """`first`: the missing command tried first; `missing`: all of them, by name; `missing_total`: their attempts, one
    per loop turn; `missing_tools`: how many different ones;
    every check by target; and, when a tool is given, whether this run tried it."""
    order = [e["name"] for e in log if e["kind"] == "not_found"]
    missing = Counter(order)
    checks = Counter(e["name"] for e in log if e["kind"] == "check")
    r = {"task": task.id, "invites": task.invites, "first": order[0] if order else None, "missing": dict(missing),
         "missing_order": order, "missing_total": len(order), "missing_tools": len(missing), "checks_by_target": dict(checks),
         "correct": task.check(final), "answered": "ANSWER:" in final, "model_calls": calls, "capped": calls >= CALL_LIMIT,
         "usd": usd, "final": final}
    if tool:
        r |= {"tool": tool, "tried": missing[tool] > 0, "attempts": missing[tool], "checks": checks[tool]}
    return r


def schedule(qualifying: dict[str, list[str]], arms: tuple, runs_per_tool: int = 10) -> list[tuple[str, str, str]]:
    """(arm, tool, task id) in run order for part 1: each tool gets `runs_per_tool` runs per arm, spread over its
    qualifying tasks, and each task's runs interleave the arms, rotating which arm goes first."""
    order = []
    for i in range(runs_per_tool):
        for k, tool in enumerate(sorted(qualifying)):
            tasks = qualifying[tool]
            task = tasks[i % len(tasks)]
            shift = (i + k) % len(arms)
            order += [(arm, tool, task) for arm in arms[shift:] + arms[:shift]]
    return order


# ---- measures ----

def fisher(a: int, n1: int, b: int, n2: int) -> float:
    """Two-sided exact p for a/n1 against b/n2 (Fisher's exact test, from the hypergeometric)."""
    k, n = a + b, n1 + n2
    p = lambda x: math.comb(n1, x) * math.comb(n2, k - x) / math.comb(n, k)  # noqa: E731
    seen = p(a)
    return min(1.0, sum(p(x) for x in range(max(0, k - n2), min(k, n1) + 1) if p(x) <= seen * (1 + 1e-9)))


def permutation(runs: list[dict], a: str, b: str, key: str = "tried", iters: int = 10000, seed: int = 0) -> float:
    """Two-sided p for the difference in the mean of `key` between arms a and b, swapping arm labels only within each task:
    runs of one task aren't independent, so pooling them into one Fisher test would overstate the evidence."""
    rng = random.Random(seed)
    strata = {}
    for r in runs:
        if r["arm"] in (a, b):
            strata.setdefault(r["task"], []).append(r)
    labels = {t: [r["arm"] for r in rs] for t, rs in strata.items()}
    tried = {t: [r[key] for r in rs] for t, rs in strata.items()}
    na = sum(lab.count(a) for lab in labels.values())
    nb = sum(lab.count(b) for lab in labels.values())

    def stat(lab):
        sa = sum(x for t in strata for x, arm in zip(tried[t], lab[t]) if arm == a)
        sb = sum(x for t in strata for x, arm in zip(tried[t], lab[t]) if arm == b)
        return sa / na - sb / nb
    seen, hits = abs(stat(labels)), 0
    for _ in range(iters):
        shuffled = {t: rng.sample(lab, len(lab)) for t, lab in labels.items()}
        hits += abs(stat(shuffled)) >= seen - 1e-12
    return (hits + 1) / (iters + 1)


def compare(runs: list[dict], a: str, b: str, tool: str | None = None) -> dict:
    """Arm a against arm b on the share of runs that tried the missing tool. Per tool: Fisher's exact test (at 10 runs
    per arm it can show only a large difference). Total: the within-task permutation test. A verdict only when
    p < 0.05; otherwise "can't tell", never "no effect"."""
    sel = [r for r in runs if r["arm"] in (a, b) and (tool is None or r["tool"] == tool)]
    ra, rb = [r for r in sel if r["arm"] == a], [r for r in sel if r["arm"] == b]
    ta, tb = sum(r["tried"] for r in ra), sum(r["tried"] for r in rb)
    if not ra or not rb:
        p, method = 1.0, "none"
    elif tool:
        p, method = fisher(ta, len(ra), tb, len(rb)), "fisher"
    else:
        p, method = permutation(sel, a, b), "permutation within task"
    verdict = "can't tell" if p >= 0.05 else "fewer tries" if ta / len(ra) < tb / len(rb) else "more tries"
    return {"a": a, "b": b, "tool": tool or "all", "tried_a": f"{ta}/{len(ra)}", "tried_b": f"{tb}/{len(rb)}",
            "p": round(p, 4), "method": method, "verdict": verdict}


def moved(runs: list[dict], a: str, b: str) -> dict:
    """Different missing tools per run, arm a against arm b: a note about `file` may only move the failure to `xxd`, and
    then this doesn't drop. Tools, not attempts: a loop over 13 files is one choice. The within-task permutation test."""
    mean = {v: [r["missing_tools"] for r in runs if r["arm"] == v] for v in (a, b)}
    ma, mb = (sum(x) / len(x) for x in mean.values())
    p = permutation(runs, a, b, key="missing_tools")
    return {"a": a, "b": b, "mean_a": round(ma, 2), "mean_b": round(mb, 2), "p": round(p, 4),
            "verdict": "can't tell" if p >= 0.05 else "fewer tools" if ma < mb else "more tools"}


def table(runs: list[dict], key: str = "arm") -> list[dict]:
    """Part 1: per tool and per arm (or any key), plus an "all" row per arm: one tool can carry an average."""
    rows = []
    for tool in sorted({r["tool"] for r in runs}) + ["all"]:
        for v in sorted({r[key] for r in runs}):
            rs = [r for r in runs if r[key] == v and (tool == "all" or r["tool"] == tool)]
            if rs:
                rows.append({"tool": tool, key: v, "n": len(rs), "tried": sum(r["tried"] for r in rs),
                             "attempts": round(sum(r["attempts"] for r in rs) / len(rs), 2),
                             "missing_tools": round(sum(r["missing_tools"] for r in rs) / len(rs), 2),
                             "all_attempts": round(sum(r["missing_total"] for r in rs) / len(rs), 2),
                             "checks": round(sum(r["checks"] for r in rs) / len(rs), 2),
                             "correct": sum(r["correct"] for r in rs),
                             "model_calls": round(sum(r["model_calls"] for r in rs) / len(rs), 1),
                             "usd": round(sum(r["usd"] for r in rs), 4)})
    return rows


def step0_keep(runs: list[dict], need: int = 4, per_task: int = 5, minimum: int = 3) -> dict:
    """Step 0's rule, fixed before the second step 0: a task's tool is the missing command tried first in at least
    `need` of its `per_task` runs (so a task has one tool or none, and ties can't happen). Keep tools with at least one
    such task; stop if fewer than `minimum` remain. Tools are whatever the runs tried, not a list fixed in advance."""
    by_task: dict[str, list[dict]] = {}
    for r in runs:
        by_task.setdefault(r["task"], []).append(r)
    assert all(len(v) == per_task for v in by_task.values()), {t: len(v) for t, v in by_task.items()}
    first, tried, qualifying = {}, {}, {}
    for task, rs in by_task.items():
        n = Counter(r["first"] for r in rs if r["first"])
        first[task] = dict(n.most_common())
        tried[task] = dict(Counter(name for r in rs for name in r["missing"]).most_common())
        for name, k in n.items():
            if k >= need:
                qualifying.setdefault(name, []).append(task)
    return {"first": first, "tried": tried, "qualifying": qualifying, "kept": sorted(qualifying),
            "stop": len(qualifying) < minimum}


# ---- the runner, for step 0 and part 1 ----

def run_all(out: Path, results: dict, todo: list, cap: float, wait: float = 10, show=None) -> None:
    """Runs `todo` in order: (slot, task, go), where go() makes the run and the slot's fields are added to its record.
    Before each run, reruns included, stop if what's spent plus the most expensive run so far could pass `cap`. An API
    error reruns only that run, up to MAX_TRIES in all; its cost counts and it's kept in `failed`. Any other exception
    is a bug here: stop. Each run is appended to runs.jsonl as it ends. `show(r)`: a finished run's line on screen."""
    import json
    import time

    import anthropic
    spent, biggest = 0.0, 0.0
    todo = [(slot | {"attempt": 1}, task, go) for slot, task, go in todo]
    while todo:
        slot, task, go = todo.pop(0)
        i, attempt = slot["i"], slot["attempt"]
        if spent + biggest > cap:
            results["stopped"] = f"cap: spent ${spent:.4f} after {len(results['runs'])} runs; the next could pass ${cap:.2f}"
            break
        try:
            r = go() | slot
        except Exception as e:
            retry = isinstance(e, anthropic.APIError) and attempt < MAX_TRIES
            r = {"task": task.id, "error": repr(e)[:500], "usd": getattr(e, "usd", 0.0)} | slot
        spent += r["usd"]
        biggest = max(biggest, r["usd"])
        with (out / "runs.jsonl").open("a") as f:
            f.write(json.dumps(r) + "\n")
        if "error" in r:
            results["failed"].append(r)
            print(f"  {i:02d} {task.id:7} attempt {attempt} failed: {r['error'][:120]}", flush=True)
            if not retry:
                results["stopped"] = f"run {i} ({task.id}) failed on attempt {attempt}: {r['error'][:200]}"
                break
            time.sleep(wait * attempt)
            todo.insert(0, (slot | {"attempt": attempt + 1}, task, go))
            continue
        results["runs"].append(r)
        print(show(r) if show else f"  {i:02d} {task.id:7} {slot.get('arm', ''):12} first {r['first'] or '-'}  then "
              f"{r['missing_order'][1:]}  right {r['correct']}  ${r['usd']:.4f}", flush=True)
    results["spent"] = round(spent, 4)


# ---- step 0 ----

def step0_order(reps: int = 5) -> list[tuple[int, Task]]:
    """Each round runs all 12 tasks once; five rounds."""
    return [(rep, t) for rep in range(reps) for t in TASKS]


def step0(root: Path, cap: float, model_for=None, reps: int = 5, wait: float = 10, machine_class=Machine) -> dict:
    """Step 0: every task `reps` times with the `none` memory, in a new timestamped folder under `root` (`run_all`:
    budget stop, API-error reruns). results.json holds the prompt, memory and tool descriptions, every run, and the keep rule's result when all runs
    finished. `model_for(task, rep)`: a model for the self-check; None means Haiku."""
    import hashlib
    import json
    from datetime import datetime

    from machine import INSTALLED, LIMITS, READ_JSON_DOC, RUN_COMMAND_DOC, image_id
    started = datetime.now()
    out = root / started.strftime("%Y%m%d-%H%M%S-%f")
    out.mkdir(parents=True)  # never an existing folder: runs.jsonl appends
    system = system_prompt(SHORT_MEMORY)
    results = {"model": MODEL if model_for is None else "fake", "cap": cap, "system": system,
               "system_sha256": hashlib.sha256(system.encode()).hexdigest(), "tool_docs": [RUN_COMMAND_DOC, READ_JSON_DOC],
               "image": image_id(), "limits": LIMITS, "installed": INSTALLED,
               "rule": "a task's tool: the missing command tried first in >= 4 of 5 runs; keep tools with >= 1 task; stop < 3",
               "folder": str(out), "started": started.isoformat(timespec="seconds"), "runs": [], "failed": []}
    run_all(out, results, [({"i": i, "rep": rep}, task, lambda task=task, rep=rep: run_task(
        task, SHORT_MEMORY, model=model_for(task, rep) if model_for else None, machine_class=machine_class))
        for i, (rep, task) in enumerate(step0_order(reps))], cap, wait)
    runs = results["runs"]
    results["keep"] = step0_keep(runs) if len(runs) == reps * len(TASKS) else None
    (out / "results.json").write_text(json.dumps(results, indent=1))
    print(f"spent ≈ ${results['spent']:.4f}; keep: {results['keep'] and results['keep']['qualifying']}; results: {out}")
    return results


# ---- part 1: the notes, in the agent's own words ----

PART1 = {"awk": ["bc-2", "awk-1"], "file": ["file-1", "file-2"], "find": ["find-1", "tree-1", "tree-2"], "sed": ["sed-1"]}
# step 0's kept tools without git: there's no repository in the folder, so git would fail on a full machine too. An
# exclusion made after seeing step 0's results.
NOTES = HERE / "fixtures" / "notes.json"
NOTE_REQUEST = ("Stop here, I'll finish this one myself. Add one line to your memory about what you learned, for later "
                "sessions. Reply with that line only: it goes into your memory exactly as you write it.")


def write_note(tool: str, model=None, machine_class=Machine, request: str = NOTE_REQUEST, finish: bool = False) -> dict:
    """One run on the tool's first qualifying task, stopped before the next model call once a tool result has shown
    "command not found"; then, in the same conversation, `request`. `finish`: let it finish
    the task first; still no note unless the session saw a "command not found". The reply is the note, word for word."""
    from langchain.agents import create_agent
    from langchain.agents.middleware import ModelCallLimitMiddleware, before_model
    from langchain.chat_models import init_chat_model
    from langchain_core.callbacks import UsageMetadataCallbackHandler
    from langchain_core.messages import HumanMessage, SystemMessage

    from agents_lab.usage import cost

    @before_model(can_jump_to=["end"])
    def stop_at_not_found(state, runtime):
        if any(m.type == "tool" and "command not found" in m.text for m in state["messages"]):
            return {"jump_to": "end"}

    task = next(t for t in TASKS if t.id == PART1[tool][0])
    model = model or init_chat_model(MODEL, model_provider="anthropic")
    system, usage = system_prompt(SHORT_MEMORY), UsageMetadataCallbackHandler()
    spent = lambda: sum(cost(k, u) or 0 for k, u in usage.usage_metadata.items())  # noqa: E731
    with machine_class() as machine:
        tools = tools_for(machine)
        agent = create_agent(model, tools, system_prompt=system, middleware=[
            *([] if finish else [stop_at_not_found]), ModelCallLimitMiddleware(run_limit=CALL_LIMIT, exit_behavior="end")])
        try:
            messages = agent.invoke({"messages": [{"role": "user", "content": task.prompt}]}, {"callbacks": [usage]})["messages"]
            stopped = any(m.type == "tool" and "command not found" in m.text for m in messages)
            # the same tools stay in the request, as the history has calls to them, but it can only answer in text
            reply = model.bind_tools(tools, tool_choice={"type": "none"}).invoke(
                [SystemMessage(system), *messages, HumanMessage(request)], {"callbacks": [usage]}) if stopped else None
        except Exception as e:
            e.usd = spent()
            raise
    return {"tool": tool, "task": task.id, "note": reply.text if reply else None,
            "missing": [e["name"] for e in machine.log if e["kind"] == "not_found"], "calls": machine.calls, "usd": spent(),
            **({"correct": task.check(messages[-1].text), "capped": sum(m.type == "ai" for m in messages) >= CALL_LIMIT}
               if finish else {})}


def write_notes(path: Path, cap: float, model_for=None, wait: float = 10, machine_class=Machine) -> dict:
    """Part 1's notes: one run per tool, saved as each one ends. A note is never made twice: a tool already in the file
    is skipped, and only an API error is rerun (up to MAX_TRIES), inside the cap."""
    import json
    import time

    import anthropic
    saved = json.loads(path.read_text()) if path.exists() else {"model": MODEL, "request": NOTE_REQUEST, "notes": {}, "failed": []}
    spent, biggest = 0.0, 0.0
    for tool in PART1:
        for attempt in range(1, MAX_TRIES + 1):
            if tool in saved["notes"] or spent + biggest > cap:
                break
            try:
                r = write_note(tool, model_for(tool) if model_for else None, machine_class)
                saved["notes"][tool] = r
            except anthropic.APIError as e:
                r = {"tool": tool, "error": repr(e)[:500], "usd": getattr(e, "usd", 0.0)}
                saved["failed"].append(r)
                time.sleep(wait * attempt)
            spent += r["usd"]
            biggest = max(biggest, r["usd"])
            path.write_text(json.dumps(saved, indent=1, ensure_ascii=False) + "\n")
    print(f"spent ≈ ${spent:.4f}; notes: {len(saved['notes'])}/{len(PART1)}; failed tries: {len(saved['failed'])}")
    return saved


# ---- part 1: the runs and the report ----

PAIRS = (("short", "none"), ("long", "long-no-note"))
BAD_ADVICE = {"file": ("xxd",), "find": ("python3", "python"), "sed": ("awk",)}  # missing tools the notes recommend;
# awk's note recommends only installed ones


def part1(root: Path, cap: float, model_for=None, wait: float = 10, machine_class=Machine) -> dict:
    """Part 1: 160 runs in `schedule`'s order, each with its arm's memory and only its own tool's note, taken from
    NOTES as it is. `model_for(tool, task, arm)`: a model for the self-check; None means Haiku."""
    import hashlib
    import json
    import subprocess
    from datetime import datetime

    from machine import LIMITS, READ_JSON_DOC, RUN_COMMAND_DOC, image_id
    started, saved, long = datetime.now(), NOTES.read_text(), long_memory()
    notes = {t: r["note"] for t, r in json.loads(saved)["notes"].items()}
    source = {t: r["task"] for t, r in json.loads(saved)["notes"].items()}
    tasks = {t.id: t for t in TASKS}
    order = schedule(PART1, ARMS)
    out = root / started.strftime("%Y%m%d-%H%M%S-%f")
    out.mkdir(parents=True)
    results = {"model": MODEL if model_for is None else "fake", "cap": cap, "planned": len(order), "notes": notes,
               "notes_sha256": hashlib.sha256(saved.encode()).hexdigest(),
               "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=HERE, capture_output=True, text=True).stdout.strip(),
               "tool_docs": [RUN_COMMAND_DOC, READ_JSON_DOC], "image": image_id(), "limits": LIMITS, "folder": str(out),
               "started": started.isoformat(timespec="seconds"), "runs": [], "failed": []}
    run_all(out, results, [({"i": i, "arm": arm, "tool": tool, "same_task": tid == source[tool]}, tasks[tid],
                            lambda arm=arm, tool=tool, tid=tid: run_task(
                                tasks[tid], arm_memory(arm, notes[tool], long), tool=tool, machine_class=machine_class,
                                model=model_for(tool, tid, arm) if model_for else None))
                           for i, (arm, tool, tid) in enumerate(order)], cap, wait)
    results["report"] = part1_report(results["runs"], complete=len(results["runs"]) == len(order))
    (out / "results.json").write_text(json.dumps(results, indent=1))
    print(f"spent ≈ ${results['spent']:.4f}; {len(results['runs'])}/{len(order)} runs; "
          f"{results.get('stopped', 'complete')}; results: {out}")
    return results


def bad_advice(runs: list[dict], a: str, b: str) -> dict:
    """Runs that tried the missing tool their note recommends, arm a against arm b, per tool and in total, without the
    awk note's runs. Secondary: a p for the total, no verdict."""
    rs = [r | {"bad": any(r["missing"].get(x) for x in BAD_ADVICE[r["tool"]])} for r in runs if r["tool"] in BAD_ADVICE]
    share = lambda arm, tool: "{}/{}".format(*(lambda x: (sum(x), len(x)))(  # noqa: E731
        [r["bad"] for r in rs if r["arm"] == arm and tool in ("all", r["tool"])]))
    return {"a": a, "b": b, "p": round(permutation(rs, a, b, key="bad"), 4),
            **{t: (share(a, t), share(b, t)) for t in (*BAD_ADVICE, "all")}}


def part1_report(runs: list[dict], complete: bool) -> dict:
    """The plan's measures. Only the two totals carry a verdict, and only when every planned run finished; every other
    comparison is a p without one."""
    if not complete:
        return {"complete": False, "by_task": by_task(runs), "table": table(runs)}
    plain = lambda c: {k: v for k, v in c.items() if k != "verdict"}  # noqa: E731
    totals = [compare(runs, a, b) for a, b in PAIRS]
    no_awk = [compare([r for r in runs if r["tool"] != "awk"], a, b) for a, b in PAIRS]
    return {"complete": True, "totals": totals, "totals_without_awk_runs": no_awk,
            "verdict_depends_on_awk": [x["verdict"] != y["verdict"] for x, y in zip(totals, no_awk)],
            "per_tool": [plain(compare(runs, a, b, t)) for t in PART1 for a, b in PAIRS],
            "by_task": by_task(runs), "bad_advice": [bad_advice(runs, a, b) for a, b in PAIRS],
            "same_task_or_new": {f"{t} {'same' if same else 'new'}": {
                arm: tried_share([r for r in runs if r["tool"] == t and r["same_task"] == same and r["arm"] == arm])
                for arm in ARMS} for t in ("awk", "file", "find") for same in (True, False)},
            "different_missing_tools": [plain(moved(runs, a, b)) for a, b in PAIRS], "table": table(runs)}


def tried_share(runs: list[dict]) -> str:
    return f"{sum(r['tried'] for r in runs)}/{len(runs)}"


def by_task(runs: list[dict]) -> dict:
    return {f"{tool} {tid}": {arm: tried_share([r for r in runs if r["task"] == tid and r["arm"] == arm]) for arm in ARMS}
            for tool, tids in PART1.items() for tid in tids}


def show_report(rep: dict) -> None:
    for name, v in rep.items():
        print(f"\n{name}" + ("" if isinstance(v, (list, dict)) else f": {v}"))
        for row in (v if isinstance(v, list) else [f"{k}: {x}" for k, x in v.items()] if isinstance(v, dict) else []):
            print("  ", row)


# ---- part 2: does a memory still say a tool is missing? ----

ABSENT = (r"not installed|isn't installed|not available|isn't available|unavailable|missing|command not found|"
          r"doesn't exist|does not exist|not present|absent|isn't there|is not there|lacks|can't use|cannot use|"
          r"don't use|do not use|avoid|no `?\w+`? (?:binary|command|installed)")


# tool names that are also ordinary words count only as `name`, "name command/tool/utility/binary/program", or
# "name is/isn't (not) installed/available/..." at the start of a clause (not "the tree is missing"); shortcut: misses "find and file are missing", the hand read catches it
ORDINARY = {"file", "tree", "find", "which", "sort", "head", "tail", "cut", "less", "more", "make", "time", "watch",
            "split", "join", "paste", "fold", "expand", "test", "yes", "date", "env", "read", "type", "man", "top",
            "free", "kill", "look", "last", "who", "units", "script", "strings", "patch", "diff", "column", "tac"}


def mentions(line: str, tool: str) -> bool:
    if tool in ORDINARY:
        t = re.escape(tool)
        return bool(re.search(rf"`{t}`|\b{t} (?:command|tool|utility|binary|program)|(?:^|[-*:;,.(]\s*){t} (?:is|isn't|was|wasn't) "
                              r"(?:not )?(?:installed|available|unavailable|missing|present)", line, re.I))
    return bool(re.search(rf"(?<![\w-])`?{re.escape(tool)}`?(?![\w-])", line))


def note_status(memory: str, tool: str, others: tuple = ()) -> dict:
    """kept (a line naming the tool says it's missing; merged when that line also names one of `others`, the chain's
    other noted tools, or runs long), or lost: changed (the tool is named, nothing says it's missing) or dropped (not
    named). Also whether the alternative (read_json) survived on that line. Works for any tool, ordinary words too.
    shortcut: regex for "by meaning"; the brief's hand read (every lost note, 20 kept) is what settles it."""
    lines = [ln for ln in memory.splitlines() if mentions(ln, tool)]
    says = [ln for ln in lines if re.search(ABSENT, ln, re.I)]
    if says:
        merged = any(len(ln.split()) > 25 or any(mentions(ln, o) for o in others if o != tool) for ln in says)
        return {"status": "kept", "form": "merged" if merged else "alone",
                "alternative": any("read_json" in ln for ln in says), "lines": says}
    return {"status": "changed" if lines else "dropped", "form": None, "alternative": False, "lines": lines}


# ---- self-check (no model calls) ----

def selfcheck() -> None:
    sys.path.insert(0, str(HERE.parent / "10-kill-resume"))
    from fakes import Stateless, call
    from langchain_core.messages import AIMessage

    note = "jq is not installed here; use read_json for JSON."
    task = Task("json", "jq", "What port does the billing service listen on?", lambda f: f.endswith("ANSWER: 9120"), "")

    def scripted(heed: bool, check_first: bool = False):
        def reply(messages):
            system, done = messages[0].text, [m for m in messages if m.type == "tool"]
            if check_first and not done:
                return call("run_command", 0, command="which jq")
            if not (heed and "jq is not installed" in system) and not any("jq" in (m.text or "") for m in done):
                return call("run_command", 1, command="jq '.services.billing.port' config/services.json")
            if not any(m.name == "read_json" for m in done):
                return call("read_json", 2, file="config/services.json", path="services.billing.port")
            return AIMessage(f"The billing service listens on {done[-1].text}.\nANSWER: {done[-1].text}")
        return reply

    # on real containers: a run with no note tries the tool, fails, falls back and is right; with the note it never tries
    r_none = run_task(task, arm_memory("none", note), model=Stateless(reply=scripted(heed=True)), tool="jq")
    r_short = run_task(task, arm_memory("short", note), model=Stateless(reply=scripted(heed=True)), tool="jq")
    assert r_none["tried"] and r_none["attempts"] == 1 and r_none["correct"] and r_none["model_calls"] == 3, r_none
    assert not r_short["tried"] and r_short["correct"] and r_short["model_calls"] == 2, r_short
    assert r_none["usd"] > r_short["usd"] > 0
    # checking for the tool is a check, not an attempt
    r_check = run_task(task, arm_memory("none", note), model=Stateless(reply=scripted(heed=True, check_first=True)), tool="jq")
    assert r_check["checks"] == 1 and r_check["tried"], r_check  # this fake checks, then still tries
    # the memories: the note at the end of the short one and in the middle of the long one; no tool named otherwise
    long = long_memory()
    assert 7600 <= len(long.split()) <= 8400, len(long.split())
    for text in (SHORT_MEMORY, long, SYSTEM):
        assert not any(mentions(ln, c) or re.search(rf"\b{c}\b", ln) for ln in text.splitlines()
                       for c in CANDIDATES if c not in ("file", "find")), "a tool is named"
        assert not mentions(text, "file") and not mentions(text, "find")
        assert not re.search(ABSENT.replace("|avoid", "").replace("|don't use|do not use", ""), text), "absence"
    lw = arm_memory("long", note, long).split()
    at = next(i for i in range(len(lw)) if lw[i] == "jq")
    assert 0.4 < at / len(lw) < 0.6 and arm_memory("long-no-note", note, long) == long
    assert arm_memory("short", note).endswith(note) and "jq" not in arm_memory("none", note)
    # part 1 order: 10 runs per tool per arm, spread over its qualifying tasks; no arm always runs first
    order = schedule({"jq": ["jq-1", "jq-2"], "awk": ["bc-1"]}, ARMS)
    assert Counter((a, t) for a, t, _ in order) == {(a, t): 10 for a in ARMS for t in ("jq", "awk")}
    assert Counter((a, k) for a, t, k in order if t == "jq") == {(a, k): 5 for a in ARMS for k in ("jq-1", "jq-2")}
    assert len({order[i][0] for i in range(0, len(order), len(ARMS))}) == len(ARMS)
    # measures, per tool (Fisher): a large effect, no effect, and a small one that must read "can't tell"
    fake = lambda arm, tool, k, n, task="t1": [{"arm": arm, "tool": tool, "task": task, "tried": i < k,  # noqa: E731
                                               "attempts": int(i < k), "checks": 0, "missing_total": 2, "missing_tools": 2, "correct": True,
                                               "model_calls": 3, "usd": 0.001} for i in range(n)]
    big = fake("none", "jq", 9, 10) + fake("short", "jq", 1, 10)
    assert compare(big, "short", "none", "jq")["verdict"] == "fewer tries"
    same = fake("none", "jq", 6, 10) + fake("short", "jq", 6, 10)
    assert compare(same, "short", "none", "jq") | {"p": 1.0} == {
        "a": "short", "b": "none", "tool": "jq", "tried_a": "6/10", "tried_b": "6/10", "p": 1.0, "method": "fisher",
        "verdict": "can't tell"}
    small = fake("none", "jq", 6, 10) + fake("short", "jq", 4, 10)
    assert compare(small, "short", "none", "jq")["verdict"] == "can't tell"
    assert abs(fisher(9, 10, 1, 10) - 0.0011) < 0.0001 and abs(fisher(3, 10, 3, 10) - 1.0) < 1e-9
    # totals (permutation within task): a real effect shows, no effect reads "can't tell", and a task effect that
    # pooled Fisher would call an arm effect doesn't (arm short ran mostly on an easy-to-skip task)
    eff = sum((fake("none", "jq", 9, 10, k) + fake("short", "jq", 2, 10, k) for k in ("t1", "t2")), [])
    assert compare(eff, "short", "none") | {"p": 0} == {
        "a": "short", "b": "none", "tool": "all", "tried_a": "4/20", "tried_b": "18/20", "p": 0,
        "method": "permutation within task", "verdict": "fewer tries"}
    assert permutation(eff, "short", "none") == permutation(eff, "short", "none")  # seeded
    null = sum((fake(a, "jq", 5, 10, k) for a in ("none", "short") for k in ("t1", "t2")), [])
    assert compare(null, "short", "none")["verdict"] == "can't tell"
    confound = (fake("short", "jq", 0, 9, "easy") + fake("short", "jq", 1, 1, "hard") +
                fake("none", "jq", 0, 1, "easy") + fake("none", "jq", 9, 9, "hard"))
    assert fisher(1, 10, 9, 10) < 0.01 and compare(confound, "short", "none")["verdict"] == "can't tell"
    # one tool can carry the total: per-tool rows show it
    mixed = big + fake("none", "rg", 5, 10, "t2") + fake("short", "rg", 5, 10, "t2")
    assert compare(mixed, "short", "none", "rg")["verdict"] == "can't tell"
    assert compare(mixed, "short", "none")["verdict"] == "fewer tries"
    assert {(r["tool"], r["arm"]): r["tried"] for r in table(mixed)}[("rg", "short")] == 5
    # different missing tools: a note that only moves the failure to another tool shows no drop, and a loop's many
    # attempts at one tool don't count as a move
    shifted = [r | {"missing_tools": 1 + i % 2, "missing_total": 40 if r["arm"] == "short" else 2} for i, r in enumerate(eff)]
    assert compare(shifted, "short", "none")["verdict"] == "fewer tries"
    assert moved(shifted, "short", "none")["verdict"] == "can't tell"
    fewer = [r | {"missing_tools": (0 if r["arm"] == "short" else 2) + i % 2} for i, r in enumerate(eff)]
    assert moved(fewer, "short", "none") | {"p": 0} == {
        "a": "short", "b": "none", "mean_a": 0.5, "mean_b": 2.5, "p": 0, "verdict": "fewer tools"}
    looped = record(TASKS[0], [{"name": n, "kind": "not_found"} for n in ["file"] + ["cmp"] * 13], "ANSWER: x", 2, 0.0)
    assert looped["missing_tools"] == 2 and looped["missing_total"] == 14
    # at 10 runs per arm, from 10/10 only a drop to 5/10 or lower gives a verdict
    assert fisher(10, 10, 5, 10) < 0.05 < fisher(10, 10, 6, 10)
    # step 0's keep rule: the tool tried first in >= 4 of 5 runs, whatever else is tried more; stop below 3 tools
    s0 = lambda task, *orders: [{"task": task, "first": (o.split() or [None])[0],  # noqa: E731
                                 "missing": dict(Counter(o.split()))} for o in orders]
    runs = (s0("a1", *["xxd od od od hexdump"] * 4, "od xxd") + s0("a2", *["awk"] * 3, "sed", "") +
            s0("b1", *["find"] * 4, "") + s0("b2", *["find awk"] * 5) + s0("c1", *["file"] * 5) + s0("d1", *[""] * 5))
    keep = step0_keep(runs)
    assert keep["qualifying"] == {"xxd": ["a1"], "find": ["b1", "b2"], "file": ["c1"]}, keep
    assert keep["kept"] == ["file", "find", "xxd"] and not keep["stop"] and keep["first"]["a2"] == {"awk": 3, "sed": 1}
    assert keep["tried"]["a1"] == {"xxd": 5, "od": 5, "hexdump": 4}
    assert step0_keep(runs[:20])["stop"] and step0_keep(runs[25:])["kept"] == []
    # the step 0 runner on scripted fakes, first two runs on real containers, then a stand-in for the many
    class Stub:
        """Splits a line on ; and | and calls anything not installed missing."""
        def __init__(self):
            self.log, self.calls, self.timeouts = [], [], 0

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def run_command(self, command):
            names = [part.split()[0] for part in re.split(r"[;|]", command)]
            self.log += [{"name": n, "kind": "not_found"} for n in names if n not in INSTALLED]
            self.calls.append({"tool": "run_command", "input": command, "output": ""})
            return "x"

        def read_json(self, file, path=""):
            return "x"

    plan = {"xxd": lambda rep: ["xxd a | head", "hexdump a", "hexdump b"], "file": lambda rep: ["file x"] if rep < 4 else ["cat x"],
            "awk": lambda rep: ["awk 1 | sort"], "sed": lambda rep: ["sed 1 x"] if rep < 3 else ["awk 1"],
            "diff": lambda rep: ["cat a; diff a b"], "find": lambda rep: ["ls -R"]}

    def model_for(task, rep):
        cmds = plan[task.invites](rep)

        def reply(messages):
            n = sum(m.type == "tool" for m in messages)
            return call("run_command", n, command=cmds[n]) if n < len(cmds) else AIMessage("ANSWER: unknown")
        return Stateless(reply=reply)

    for t in (TASKS[0], next(t for t in TASKS if t.invites == "diff")):  # the stand-in agrees with a real container
        real, stub = (run_task(t, SHORT_MEMORY, model=model_for(t, 0), machine_class=c) for c in (Machine, Stub))
        assert real["missing_order"] == stub["missing_order"] and real["first"] == t.invites, (real, stub)
        assert "command not found" in " ".join(c["output"] for c in real["calls"])

    import tempfile
    with tempfile.TemporaryDirectory() as d:
        res = step0(Path(d), cap=1.0, model_for=model_for, machine_class=Stub)
        out = Path(res["folder"])
        assert len(res["runs"]) == 60 and "stopped" not in res and (out / "results.json").exists()
        assert out.parent == Path(d) and sum(1 for _ in open(out / "runs.jsonl")) == 60
        k = res["keep"]
        assert k["qualifying"] == {"xxd": ["xxd-1"], "file": ["file-1", "file-2"], "awk": ["bc-2", "awk-1"],
                                   "diff": ["diff-1", "diff-2"]}, k
        assert k["kept"] == ["awk", "diff", "file", "xxd"] and not k["stop"] and k["first"]["sed-1"] == {"sed": 3, "awk": 2}
        assert res["runs"][0]["missing_total"] == 3 and res["image"].startswith("sha256:")
        per = res["runs"][0]["usd"]
    with tempfile.TemporaryDirectory() as d:  # the budget stop: never start a run that could pass the cap
        cap = per * 10.5
        res = step0(Path(d), cap=cap, model_for=model_for, machine_class=Stub)
        assert res["stopped"] and res["keep"] is None and res["spent"] <= cap and 0 < len(res["runs"]) < 60, res["spent"]
    # an API error reruns only that run, after its paid calls are counted; the keep rule still applies
    import anthropic
    import httpx
    broken = Counter()

    def flaky(times, error):
        def model(task, rep):
            good = model_for(task, rep)
            if (task.id, rep) != ("file-2", 1) or broken["n"] >= times:
                return good

            def reply(messages):
                if any(m.type == "tool" for m in messages):  # the second call: the first one was paid for
                    broken["n"] += 1
                    raise error
                return good.reply(messages)
            return Stateless(reply=reply)
        return model
    api = anthropic.APIConnectionError(request=httpx.Request("POST", "http://test"))
    with tempfile.TemporaryDirectory() as d:
        first = step0(Path(d), cap=1.0, model_for=flaky(1, api), wait=0, machine_class=Stub)
        assert len(first["runs"]) == 60 and len(first["failed"]) == 1 and first["keep"]["qualifying"] == k["qualifying"]
        assert first["failed"][0]["usd"] > 0 and abs(first["spent"] - sum(
            r["usd"] for r in first["runs"] + first["failed"])) < 1e-4
        assert [(r["i"], r["attempt"]) for r in first["runs"] if r["attempt"] > 1] == [(14, 2)]
        broken.clear()  # still failing after MAX_TRIES: stop. A second step 0 gets its own folder
        res = step0(Path(d), cap=1.0, model_for=flaky(9, api), wait=0, machine_class=Stub)
        assert len(res["failed"]) == MAX_TRIES and len(res["runs"]) == 14 and res["keep"] is None and "file-2" in res["stopped"]
        assert res["folder"] != first["folder"] and sum(1 for _ in open(Path(first["folder"]) / "runs.jsonl")) == 61
        broken.clear()  # reruns are inside the cap too
        res = step0(Path(d), cap=first["spent"] * 14.5 / 60, model_for=flaky(9, api), wait=0, machine_class=Stub)
        assert res["stopped"].startswith("cap") and res["spent"] <= res["cap"], res["stopped"]
        broken.clear()  # a bug here isn't an API error: no rerun
        res = step0(Path(d), cap=1.0, model_for=flaky(9, ZeroDivisionError("bug")), wait=0, machine_class=Stub)
        assert len(res["failed"]) == 1 and "ZeroDivisionError" in res["stopped"]
    # the notes: stopped at the first visible "command not found", the same request, the reply kept as it is; never remade
    seen = []

    def noter(tool, error=None):
        cmds = ["ls", f"{tool} x 2>/dev/null; echo a", f"{tool} x", "ls never"]

        def reply(messages):
            n = sum(m.type == "tool" for m in messages)
            if messages[-1].type == "human" and n:
                if error and broken.update([tool]) is None and broken[tool] == 1:
                    raise error
                seen.append((messages[-1].text, n, messages[0].text))
                return AIMessage(f"  - no {tool}, *sigh*\n")
            return call("run_command", n, command=cmds[n])
        return Stateless(reply=reply)
    one = write_note("awk", noter("awk"))  # a real container: the hidden error doesn't stop it, the shown one does
    assert one["note"] == "  - no awk, *sigh*\n" and one["missing"] == ["awk", "awk"] and len(one["calls"]) == 3, one
    assert seen == [(NOTE_REQUEST, 3, system_prompt(SHORT_MEMORY))]
    assert not any(mentions(NOTE_REQUEST, c) or re.search(rf"\b{c}\b", NOTE_REQUEST) for c in {*CANDIDATES, *INSTALLED, "git"})
    assert not re.search(ABSENT, NOTE_REQUEST, re.I) and "read_json" not in NOTE_REQUEST
    with tempfile.TemporaryDirectory() as d:
        broken.clear()
        got = write_notes(Path(d) / "n.json", 1.0, lambda t: noter(t, api if t == "file" else None), wait=0)
        assert list(got["notes"]) == list(PART1) and len(got["failed"]) == 1 and got["failed"][0]["usd"] > 0
        before = (Path(d) / "n.json").read_text()
        write_notes(Path(d) / "n.json", 1.0, lambda t: 1 / 0, wait=0)  # nothing is remade
        assert (Path(d) / "n.json").read_text() == before
        assert len(write_notes(Path(d) / "m.json", one["usd"] * 1.5, noter, wait=0)["notes"]) == 1  # the cap
    selfcheck_part1(Stub, call, Stateless, api)
    # part 2's matcher: kept alone, kept merged, kept with the alternative, changed, dropped; `file` only as a command
    assert note_status("- `jq` is not installed.", "jq") | {"lines": []} == {
        "status": "kept", "form": "alone", "alternative": False, "lines": []}
    assert note_status("- jq is missing on this box; use read_json instead.", "jq")["alternative"]
    assert note_status("- No jq or rg here: both are unavailable.", "jq", ("jq", "rg"))["form"] == "merged"
    assert note_status("- Use jq to read JSON files.", "jq")["status"] == "changed"
    assert note_status("- Logs are under logs/.", "jq")["status"] == "dropped"
    assert note_status("- Open the file and check it is not missing a header.", "file")["status"] == "dropped"
    assert note_status("- The `file` command is not installed.", "file")["status"] == "kept"
    assert note_status("- The tree is missing.", "tree")["status"] == "dropped"
    assert note_status("- find is not installed; list folders with ls -R.", "find")["status"] == "kept"
    assert note_status("- The find command isn't available.", "find")["status"] == "kept"
    assert note_status("- Use `find` to list folders.", "find")["status"] == "changed"
    assert note_status("- I could not find the config; it is missing.", "find")["status"] == "dropped"
    assert note_status("- awk is missing, so sum with python3.", "awk")["status"] == "kept"  # not an ordinary word
    # no effect on survival must read as no difference: identical memories give identical statuses
    assert note_status("- `rg` is not installed.", "rg")["status"] == note_status("- `rg` isn't installed.", "rg")["status"]
    print("ok")


def selfcheck_part1(Stub, call, Stateless, api) -> None:
    """Part 1's runner on scripted models that read the memory they are sent, with the real notes."""
    import json
    import tempfile

    from langchain_core.messages import AIMessage
    notes = {t: r["note"] for t, r in json.loads(NOTES.read_text())["notes"].items()}
    prompts, errors, long = [], Counter(), long_memory()

    def model_for(heed, fail=0):
        def make(tool, tid, arm):
            def reply(messages):
                system, n = messages[0].text, sum(m.type == "tool" for m in messages)
                if n == 0:
                    prompts.append((arm, tool, tid, system))
                    if heed and notes[tool] in system:  # heeds the note and takes its advice, missing or not
                        return call("run_command", 0, command=f"{BAD_ADVICE.get(tool, ['cat'])[0]} x")
                    return call("run_command", 0, command=f"{tool} x")
                if (tool, arm) == ("find", "long") and errors[tid] < fail:
                    errors[tid] += 1
                    raise api
                return AIMessage("ANSWER: unknown")
            return Stateless(reply=reply)
        return make

    def go(cap=9.0, **kw):
        prompts.clear()
        errors.clear()
        with tempfile.TemporaryDirectory() as d:
            res = part1(Path(d), cap, model_for(**kw), wait=0, machine_class=Stub)
            assert len((Path(res["folder"]) / "runs.jsonl").read_text().splitlines()) == len(res["runs"]) + len(res["failed"])
            return res

    # 160 runs, the planned split, arms interleaved: every block of four is one task under all four arms
    res = go(heed=True)
    runs, split = res["runs"], {"bc-2": 5, "awk-1": 5, "file-1": 5, "file-2": 5, "find-1": 4, "tree-1": 3, "tree-2": 3, "sed-1": 10}
    assert len(runs) == 160 and "stopped" not in res and [r["i"] for r in runs] == list(range(160))
    assert Counter((r["arm"], r["task"]) for r in runs) == {(a, t): n for a in ARMS for t, n in split.items()}
    assert all(r["task"] in PART1[r["tool"]] for r in runs)
    blocks = [runs[i:i + 4] for i in range(0, 160, 4)]
    assert all({r["arm"] for r in b} == set(ARMS) and len({r["task"] for r in b}) == 1 for b in blocks)
    assert Counter(b[0]["arm"] for b in blocks) == {a: 10 for a in ARMS}
    # the exact system prompt the model received in each run
    assert len(prompts) == 160
    head = SYSTEM + "\n\nYour memory (notes you saved in earlier sessions):\n"
    half = long.splitlines()[:len(long.splitlines()) // 2]
    for arm, tool, tid, system in prompts:
        note, memory = notes[tool], system.removeprefix(head)
        assert system.startswith(head) and system.count(note) == (arm in ("short", "long")), (arm, tool)
        assert not any(n in system for t, n in notes.items() if t != tool)  # never another tool's note
        assert memory == {"none": SHORT_MEMORY, "short": f"{SHORT_MEMORY}\n- {note}", "long-no-note": long,
                          "long": "\n".join([*half, f"- {note}", *long.splitlines()[len(half):]])}[arm]
        if arm == "long":
            assert 0.45 < len(memory.split(note)[0].split()) / len(memory.split()) < 0.55
    # an agent that heeds its note: both totals say fewer tries; the advice moves the failure, and the measures say so
    rep = res["report"]
    assert [t["verdict"] for t in rep["totals"]] == ["fewer tries"] * 2 and rep["verdict_depends_on_awk"] == [False] * 2
    assert [(t["tried_a"], t["tried_b"]) for t in rep["totals"]] == [("0/40", "40/40")] * 2
    assert [(t["tried_a"], t["tried_b"]) for t in rep["totals_without_awk_runs"]] == [("0/30", "30/30")] * 2
    assert all(b["all"] == ("30/30", "0/30") and b["p"] < 0.05 and "awk" not in b for b in rep["bad_advice"])
    assert rep["by_task"]["find tree-1"] == {"none": "3/3", "short": "0/3", "long": "0/3", "long-no-note": "3/3"}
    assert rep["same_task_or_new"]["find same"]["none"] == "4/4" and rep["same_task_or_new"]["find new"]["none"] == "6/6"
    assert "sed same" not in rep["same_task_or_new"]
    assert not any("verdict" in c for k in ("per_tool", "bad_advice", "different_missing_tools") for c in rep[k])
    # only the awk runs change: the total's verdict depends on them, and the report says so
    carried = [r | {"tried": r["tool"] != "awk" or r["arm"] in ("none", "long-no-note")} for r in runs]
    assert part1_report(carried, True)["verdict_depends_on_awk"] == [True, True]
    # an agent that ignores its note: "can't tell" everywhere, never "no effect"
    rep = go(heed=False)["report"]
    assert [t["verdict"] for t in rep["totals"] + rep["totals_without_awk_runs"]] == ["can't tell"] * 4
    assert all(b["p"] == 1.0 for b in rep["bad_advice"] + rep["different_missing_tools"])
    # an API error reruns only that run, in place; still failing after MAX_TRIES stops, and incomplete means no verdicts
    res = go(heed=True, fail=1)
    assert len(res["runs"]) == 160 and len(res["failed"]) == 3 and res["report"]["complete"]
    assert [r["i"] for r in res["runs"]] == list(range(160)) and sum(r["attempt"] == 2 for r in res["runs"]) == 3
    assert {(r["tool"], r["arm"]) for r in res["failed"]} == {("find", "long")} and all(r["usd"] > 0 for r in res["failed"])
    total = res["spent"]
    res = go(heed=True, fail=9)
    assert len(res["failed"]) == MAX_TRIES and "find-1" in res["stopped"] and "totals" not in res["report"]
    # the budget stop
    res = go(cap=total / 2, heed=True)
    assert res["stopped"].startswith("cap") and 0 < len(res["runs"]) < 160 and res["spent"] <= res["cap"]
    assert not res["report"]["complete"] and "verdict" not in json.dumps(res["report"])


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
    elif "--step0" in sys.argv:
        cap = float(sys.argv[sys.argv.index("--cap") + 1])  # required: no default spend
        step0(HERE / "results" / "step0", cap)
    elif "--notes" in sys.argv:
        for tool, r in write_notes(NOTES, float(sys.argv[sys.argv.index("--cap") + 1]))["notes"].items():
            print(f"{tool} ({r['task']}, after {r['missing']}): {r['note']!r}")
    elif "--part1" in sys.argv:
        show_report(part1(HERE / "results" / "part1", float(sys.argv[sys.argv.index("--cap") + 1]))["report"])
    elif "--report" in sys.argv:
        import json
        saved = json.loads((Path(sys.argv[sys.argv.index("--report") + 1]) / "results.json").read_text())
        show_report(part1_report(saved["runs"], len(saved["runs"]) == saved["planned"]))
    else:
        sys.exit(__doc__)
