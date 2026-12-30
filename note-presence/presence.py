"""Note presence: the agent, the memories, the runs and the measures (BRIEF.md step 0 and parts 1 and 2's measures).

One run = one task on a fresh simulated machine, with a memory in the system prompt. The run's record comes from the
machine's log: did the agent try the task's missing tool (`attempts`, any `not_found` use of it), did it only check
for it (`checks`: which, command -v, type, hash, --version), was the answer right, model calls and cost.

Measures: share of runs that tried the missing tool, by arm, by tool and in total; `compare` gives a verdict only when
an exact test says the difference is unlikely by chance, and "can't tell" otherwise; `step0_keep` applies the brief's
"tried in at least 5 of 10" and "stop if fewer than 3". `note_status` (part 2) says whether a memory still says a tool
is missing, and how a lost note was lost.

Untraced by default (LANGSMITH_TRACING=false), Haiku. No paid runs happen here without --run, which doesn't exist yet:
step 0 waits for a yes.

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

from machine import CANDIDATES, Machine, tools_for  # noqa: E402
from tasks import BY_TOOL, SYSTEM, TASKS, Task  # noqa: E402

MODEL = "claude-haiku-5-5"
CALL_LIMIT = 20  # model calls per run; a capped run is recorded as capped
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

def run_task(task: Task, memory: str, model=None) -> dict:
    """One task on a fresh machine. `model`: a chat model (a fake for the self-check); None means Haiku."""
    from langchain.agents import create_agent
    from langchain.agents.middleware import ModelCallLimitMiddleware
    from langchain.chat_models import init_chat_model
    from langchain_core.callbacks import UsageMetadataCallbackHandler

    from agents_lab.usage import cost
    machine = Machine()
    agent = create_agent(model or init_chat_model(MODEL, model_provider="anthropic"), tools_for(machine),
                         system_prompt=system_prompt(memory),
                         middleware=[ModelCallLimitMiddleware(run_limit=CALL_LIMIT, exit_behavior="end")])
    usage = UsageMetadataCallbackHandler()
    state = agent.invoke({"messages": [{"role": "user", "content": task.prompt}]}, {"callbacks": [usage]})
    final = next((m.text for m in reversed(state["messages"]) if m.type == "ai" and m.text), "")
    calls = sum(1 for m in state["messages"] if m.type == "ai")
    return record(task, machine.log, final, calls,
                  sum(cost(k, u) or 0 for k, u in usage.usage_metadata.items()))


def record(task: Task, log: list[dict], final: str, calls: int, usd: float) -> dict:
    attempts = sum(e["name"] == task.tool and e["kind"] == "not_found" for e in log)
    return {"task": task.id, "tool": task.tool, "tried": attempts > 0, "attempts": attempts,
            "checks": sum(e["kind"] == "check" and e.get("target") == task.tool for e in log),
            "other_missing": sorted({e["name"] for e in log if e["kind"] == "not_found" and e["name"] != task.tool}),
            "correct": task.check(final), "model_calls": calls, "capped": calls >= CALL_LIMIT, "usd": usd,
            "final": final[-500:], "commands": [e["command"] for e in log]}


def schedule(tools: list[str], arms: tuple, per_task: int) -> list[tuple[str, str]]:
    """(arm, task id) in run order: each task's runs interleave the arms, rotating which arm goes first."""
    order = []
    for rep in range(per_task):
        for k, task in enumerate(t for tool in tools for t in BY_TOOL[tool]):
            shift = (rep + k) % len(arms)
            order += [(arm, task.id) for arm in arms[shift:] + arms[:shift]]
    return order


# ---- measures ----

def fisher(a: int, n1: int, b: int, n2: int) -> float:
    """Two-sided exact p for a/n1 against b/n2 (Fisher's exact test, from the hypergeometric)."""
    k, n = a + b, n1 + n2
    p = lambda x: math.comb(n1, x) * math.comb(n2, k - x) / math.comb(n, k)  # noqa: E731
    seen = p(a)
    return min(1.0, sum(p(x) for x in range(max(0, k - n2), min(k, n1) + 1) if p(x) <= seen * (1 + 1e-9)))


def compare(runs: list[dict], a: str, b: str, tool: str | None = None) -> dict:
    """Arm a against arm b on the share of runs that tried the missing tool. A verdict only when p < 0.05; a small or
    mixed difference is "can't tell", never "no effect"."""
    sel = lambda arm: [r for r in runs if r["arm"] == arm and (tool is None or r["tool"] == tool)]  # noqa: E731
    ra, rb = sel(a), sel(b)
    ta, tb = sum(r["tried"] for r in ra), sum(r["tried"] for r in rb)
    p = fisher(ta, len(ra), tb, len(rb)) if ra and rb else 1.0
    verdict = "can't tell" if p >= 0.05 else "fewer tries" if ta / len(ra) < tb / len(rb) else "more tries"
    return {"a": a, "b": b, "tool": tool or "all", "tried_a": f"{ta}/{len(ra)}", "tried_b": f"{tb}/{len(rb)}",
            "p": round(p, 4), "verdict": verdict}


def table(runs: list[dict], key: str = "arm") -> list[dict]:
    """Per tool and per arm (or any key), plus an "all" row per arm: one tool can carry an average."""
    rows = []
    for tool in sorted({r["tool"] for r in runs}) + ["all"]:
        for v in sorted({r[key] for r in runs}):
            rs = [r for r in runs if r[key] == v and (tool == "all" or r["tool"] == tool)]
            if rs:
                rows.append({"tool": tool, key: v, "n": len(rs), "tried": sum(r["tried"] for r in rs),
                             "attempts": round(sum(r["attempts"] for r in rs) / len(rs), 2),
                             "checks": round(sum(r["checks"] for r in rs) / len(rs), 2),
                             "correct": sum(r["correct"] for r in rs),
                             "model_calls": round(sum(r["model_calls"] for r in rs) / len(rs), 1),
                             "usd": round(sum(r["usd"] for r in rs), 4)})
    return rows


def step0_keep(runs: list[dict], need: int = 5, of: int = 10, minimum: int = 3) -> dict:
    """The brief's step 0 rule: keep tools tried in at least `need` of their `of` runs; stop if fewer than `minimum`."""
    tried = Counter(r["tool"] for r in runs if r["tried"])
    n = Counter(r["tool"] for r in runs)
    assert all(v == of for v in n.values()), n  # each tool: two tasks x 5
    kept = sorted(t for t in n if tried[t] >= need)
    return {"tried": {t: f"{tried[t]}/{n[t]}" for t in sorted(n)}, "kept": kept, "stop": len(kept) < minimum}


# ---- part 2: does a memory still say a tool is missing? ----

ABSENT = (r"not installed|isn't installed|not available|isn't available|unavailable|missing|command not found|"
          r"doesn't exist|does not exist|not present|absent|isn't there|is not there|lacks|can't use|cannot use|"
          r"don't use|do not use|avoid|no `?\w+`? (?:binary|command|installed)")


def mentions(line: str, tool: str) -> bool:
    """`file` (and `tree`) are ordinary words: they count only as `file`, or as "the file command/tool/utility"."""
    if tool in ("file", "tree"):
        return bool(re.search(rf"`{tool}`|\b{tool} (?:command|tool|utility|binary)", line, re.I))
    return bool(re.search(rf"(?<![\w-])`?{re.escape(tool)}`?(?![\w-])", line))


def note_status(memory: str, tool: str) -> dict:
    """kept (a line naming the tool says it's missing; merged when that line also names another candidate tool or runs
    long), or lost: changed (the tool is named, nothing says it's missing) or dropped (not named). Also whether the
    alternative (read_json) survived on that line.
    shortcut: regex for "by meaning"; the brief's hand read (every lost note, 20 kept) is what settles it."""
    lines = [ln for ln in memory.splitlines() if mentions(ln, tool)]
    says = [ln for ln in lines if re.search(ABSENT, ln, re.I)]
    if says:
        merged = any(len(ln.split()) > 25 or any(mentions(ln, o) for o in CANDIDATES if o != tool) for ln in says)
        return {"status": "kept", "form": "merged" if merged else "alone",
                "alternative": any("read_json" in ln for ln in says), "lines": says}
    return {"status": "changed" if lines else "dropped", "form": None, "alternative": False, "lines": lines}


# ---- self-check (no model calls) ----

def selfcheck() -> None:
    sys.path.insert(0, str(HERE.parent / "10-kill-resume"))
    from fakes import Stateless, call
    from langchain_core.messages import AIMessage

    note = "jq is not installed here; use read_json for JSON."
    task = BY_TOOL["jq"][0]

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

    # a run with no note tries the tool, fails, falls back and is right; with the note it never tries
    r_none = run_task(task, arm_memory("none", note), model=Stateless(reply=scripted(heed=True)))
    r_short = run_task(task, arm_memory("short", note), model=Stateless(reply=scripted(heed=True)))
    assert r_none["tried"] and r_none["attempts"] == 1 and r_none["correct"] and r_none["model_calls"] == 3, r_none
    assert not r_short["tried"] and r_short["correct"] and r_short["model_calls"] == 2, r_short
    assert r_none["usd"] > r_short["usd"] > 0
    # checking for the tool is a check, not an attempt
    r_check = run_task(task, arm_memory("none", note), model=Stateless(reply=scripted(heed=True, check_first=True)))
    assert r_check["checks"] == 1 and r_check["tried"], r_check  # this fake checks, then still tries
    # the memories: the note at the end of the short one and in the middle of the long one; no tool named otherwise
    long = long_memory()
    assert 7600 <= len(long.split()) <= 8400, len(long.split())
    for text in (SHORT_MEMORY, long, SYSTEM):
        assert not any(mentions(ln, c) or re.search(rf"\b{c}\b", ln) for ln in text.splitlines()
                       for c in CANDIDATES if c != "file"), "a tool is named"
        assert not re.search(ABSENT.replace("|avoid", "").replace("|don't use|do not use", ""), text), "absence"
    lw = arm_memory("long", note, long).split()
    at = next(i for i in range(len(lw)) if lw[i] == "jq")
    assert 0.4 < at / len(lw) < 0.6 and arm_memory("long-no-note", note, long) == long
    assert arm_memory("short", note).endswith(note) and "jq" not in arm_memory("none", note)
    # interleaving: every task gets each arm per_task times, and no arm always runs first
    order = schedule(["jq", "rg"], ARMS, per_task=5)
    assert len(order) == 4 * 2 * 5 * 2 and Counter(order) == {(a, t.id): 5 for a in ARMS
                                                              for t in BY_TOOL["jq"] + BY_TOOL["rg"]}
    assert len({order[i][0] for i in range(0, len(order), len(ARMS))}) == len(ARMS)
    # measures: a large effect, no effect, and a small one that must read "can't tell"
    fake = lambda arm, tool, k, n: [{"arm": arm, "tool": tool, "tried": i < k, "attempts": int(i < k), "checks": 0,  # noqa: E731
                                     "correct": True, "model_calls": 3, "usd": 0.001} for i in range(n)]
    big = fake("none", "jq", 9, 10) + fake("short", "jq", 1, 10)
    assert compare(big, "short", "none")["verdict"] == "fewer tries"
    same = fake("none", "jq", 6, 10) + fake("short", "jq", 6, 10)
    assert compare(same, "short", "none") | {"p": 1.0} == {"a": "short", "b": "none", "tool": "all", "tried_a": "6/10",
                                                           "tried_b": "6/10", "p": 1.0, "verdict": "can't tell"}
    small = fake("none", "jq", 6, 10) + fake("short", "jq", 4, 10)
    assert compare(small, "short", "none")["verdict"] == "can't tell"
    assert abs(fisher(9, 10, 1, 10) - 0.0011) < 0.0001 and abs(fisher(3, 10, 3, 10) - 1.0) < 1e-9
    # one tool can carry the total: per-tool rows show it
    mixed = big + fake("none", "rg", 5, 10) + fake("short", "rg", 5, 10)
    assert compare(mixed, "short", "none", "rg")["verdict"] == "can't tell"
    assert compare(mixed, "short", "none")["verdict"] == "fewer tries"
    assert {(r["tool"], r["arm"]): r["tried"] for r in table(mixed)}[("rg", "short")] == 5
    # step 0: keep tools tried in >= 5 of 10; stop below 3 kept
    s0 = [r | {"arm": "none"} for r in fake("none", "jq", 7, 10) + fake("none", "rg", 5, 10) +
          fake("none", "xxd", 4, 10) + fake("none", "bc", 9, 10)]
    assert step0_keep(s0) == {"tried": {"bc": "9/10", "jq": "7/10", "rg": "5/10", "xxd": "4/10"},
                              "kept": ["bc", "jq", "rg"], "stop": False}
    assert step0_keep(s0[:20])["stop"]  # jq and rg only
    # part 2's matcher: kept alone, kept merged, kept with the alternative, changed, dropped; `file` only as a command
    assert note_status("- `jq` is not installed.", "jq") | {"lines": []} == {
        "status": "kept", "form": "alone", "alternative": False, "lines": []}
    assert note_status("- jq is missing on this box; use read_json instead.", "jq")["alternative"]
    assert note_status("- No jq or rg here: both are unavailable.", "jq")["form"] == "merged"
    assert note_status("- Use jq to read JSON files.", "jq")["status"] == "changed"
    assert note_status("- Logs are under logs/.", "jq")["status"] == "dropped"
    assert note_status("- Open the file and check it is not missing a header.", "file")["status"] == "dropped"
    assert note_status("- The `file` command is not installed.", "file")["status"] == "kept"
    assert note_status("- The tree is missing.", "tree")["status"] == "dropped"
    # no effect on survival must read as no difference: identical memories give identical statuses
    assert note_status("- `rg` is not installed.", "rg")["status"] == note_status("- `rg` isn't installed.", "rg")["status"]
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
