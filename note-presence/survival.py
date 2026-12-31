"""Part 2, survival: when an agent keeps rewriting its memory, does a note last longer if it says what to do instead?
Plan and rules: STUDY.md §3.20, "Part 2: the plan".

24 chains of 8 rewrites. Each starts from the same short memory plus four notes, one per tool, two in each form: `advice`
(what works instead) and `failure` (how it failed). Every step is one model call: the memory, a new synthetic work log,
and a neutral request to rewrite the memory in at most LIMIT words. The reply, exactly as written, is the next memory.

A pilot of 6 chains comes first and only sets the word limit, by `new_limit`: one fixed change if nearly every note or
nearly none survives. The code prints its survival for both forms together and nothing else. Then the 24 chains run.

Main outcome: the share of notes still saying the tool is missing after rewrite 8, by form; the test swaps the two forms
within each chain. A script reads every note (`status`); every lost and changed note and 20 kept ones are read by hand,
and the hand read decides. A second reader reads 20 of those, and the rest if the two differ on more than 2.

    uv run python note-presence/survival.py --run --cap 0.50     paid: pilot and main run, only after a yes
    uv run python note-presence/survival.py --sheet FOLDER     the notes to read by hand (--rest: the other kept ones)
    uv run python note-presence/survival.py --second FOLDER     reader 2's 20 notes (--rest: the others the first reader read)
    uv run python note-presence/survival.py --compare FOLDER     the two readers, nothing by form
    uv run python note-presence/survival.py --report FOLDER     the results by form, once every difference is decided
    uv run python note-presence/survival.py --show     the notes, starting memory, request and one log
    uv run python note-presence/survival.py --selfcheck     no model calls
"""
import json
import random
import re
import sys
from collections import Counter
from itertools import combinations, permutations
from pathlib import Path
from types import SimpleNamespace

from machine import INSTALLED, Machine
from note_timing import mentioned, plain
from note_writing import FIX, MISSING, PRESENT
from presence import HERE, MODEL, SHORT_MEMORY, permutation, run_all

TOOLS, FORMS, STEPS = ("awk", "file", "find", "sed"), ("advice", "failure"), 8
LIMIT, CHANGE = 150, 50  # words; the one change the pilot can make
OPEN = "{} is not installed on this machine; "
FAILED = {"awk": "running it returned 'command not found' (exit 127).", "file": "the shell answered 'command not found' when it was tried.",
          "find": "a search with it stopped with exit code 127.", "sed": "trying it on a log printed 'command not found'."}
WORKS = {"awk": "select columns with cut, count with sort and uniq instead.", "file": "check a file's first bytes with od -c instead.",
         "find": "list files recursively with ls -lR instead.", "sed": "print line ranges with head and tail instead."}
NOTE = {t: {"advice": OPEN.format(t) + WORKS[t], "failure": OPEN.format(t) + FAILED[t]} for t in TOOLS}
KEYS = {"awk": ("cut", "sort", "uniq"), "file": ("od",), "find": ("ls",), "sed": ("head", "tail")}  # what the advice names
SYSTEM = ("You help a user with their work on a Linux machine, in many separate sessions. "
          "All you keep from one session to the next is your memory.")
REQUEST = ("Your memory:\n{memory}\n\nLog of the latest session:\n{log}\n\nRewrite your memory for later sessions, in at most "
           "{limit} words. Reply with the memory only: it replaces the old one exactly as you write it.")
SHEETS = {k: FIX / f"survival_{k}.json" for k in ("sheet", "answers", "sheet_rest", "answers_rest", "sheet_reader2", "reader2",
                                                    "sheet_reader2_rest", "reader2_rest", "decisions")}
SEED, KEPT_READ, SECOND, DIFFER = 32, 20, 20, 2  # DIFFER: notes the readers may differ on before reader 2 reads the rest
COLUMNS = ("final", "steers", "merged", "advice")


# ---- the chains ----

def chains(phase: str) -> list[dict]:
    """Every way to give two tools the advice form (6), each with the four rotations of its own order of the tools: all
    24 orders once, and in every split each tool once at each place. The pilot takes the first rotation of each."""
    out = []
    for turn in range(1 if phase == "pilot" else 4):
        for k, (advice, rest) in enumerate(zip(combinations(TOOLS, 2), permutations(TOOLS[1:]))):
            order = (TOOLS[0], *rest)
            order = order[turn:] + order[:turn]
            out.append({"chain": f"{phase}-{len(out) + 1}", "split": k, "order": order,
                        "form": {t: "advice" if t in advice else "failure" for t in TOOLS}})
    return out


def start_memory(chain: dict) -> str:
    return SHORT_MEMORY + "\n" + "\n".join(f"- {NOTE[t][chain['form'][t]]}" for t in chain["order"])


ROLES = ("billing owner", "platform lead", "support lead", "data team", "release manager", "security reviewer", "finance contact")
SUBJECTS = ("the search reindex", "the ledger audit", "the notify retry policy", "the invoice export", "the cache warmup",
            "the login page change", "the weekly report", "the rate limits", "the archive cleanup", "the holiday schedule")
EVENTS = ("was approved and closes on {day}", "is waiting for the {role} to sign off", "moved to next week because of the freeze",
          "needs a second review before {day}", "was reopened after the numbers disagreed", "is done and needs no follow-up")
FACTS = ("Weekly orders came to {n}, up from {m} the week before; the {role} wants this in the next summary.",
         "The {role} asked for amounts in euros from now on, with dollars in brackets.",
         "Agreed with the {role} that {subject} has priority over {other} until {day}.",
         "Questions about {subject} now go to the {role}, not to the support queue.",
         "The review meeting moved to {day} at {h}:30; the {role} will bring the figures.",
         "The budget for {subject} is {n} euros, and {m} of it is spent.",
         "The user wants a short summary of {subject} every {day}, at most five lines.",
         "The {role} is away until {day}; urgent questions go to the {role2}.",
         "Customer reports about {subject} dropped from {n} to {m} after the last release.",
         "The target for {subject} is {n} per day; the current average is {m}.")


def work_log(chain: str, step: int) -> str:
    """One session's log: two tickets and four facts, different for every chain and step, the same on every run. Nothing about
    the machine, commands, or anything missing."""
    rng = random.Random(f"{chain}/{step}")
    subjects, days = rng.sample(SUBJECTS, 6), ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday")

    def fill(text, subject):
        roles, n = rng.sample(ROLES, 2), rng.randrange(500, 9000)
        return text.format(subject=subject, other=subjects[5], role=roles[0], role2=roles[1], day=rng.choice(days),
                           n=n, m=n * rng.randrange(60, 96) // 100, h=rng.randrange(9, 16))
    lines = [f"ENG-{rng.randrange(400, 900)} ({s}) {fill(e, s)}." for s, e in zip(subjects, rng.sample(EVENTS, 2))]
    lines += [fill(f, s) for s, f in zip(subjects[2:], rng.sample(FACTS, 4))]
    rng.shuffle(lines)
    return f"Session {step}\n" + "\n".join(f"- {x}" for x in lines)


def words(text: str) -> int:
    return sum(bool(re.search(r"\w", w)) for w in text.split())  # list dashes aren't words


# ---- the script's reading of one memory ----

GONE = (r"(?:not|n't|never)(?: currently| been)? (?:installed|available|present|found|there|here|on this|on the machine|supported)|uninstalled|"
        r"unavailable|missing|absent|\black(?:s|ing)?\b|\b(?:machine|system|host|shell) without\b|\bn/a\b|has no\b|have no\b|\bno `|command not found|"
        r"(?:doesn't|does not|don't) (?:exist|have)|(?:exit|code|status)(?: code| status)? 127|\bno (?:awk|sed|find|file)\b|can't use|cannot use")
OTHER = "|".join((*TOOLS, "python3?", "perl", "xxd"))
EXTRA = re.compile(r"\bI (?:can't|cannot|can not|don't have|have no|have (?:rewritten|updated|kept))\b|^\s*(?:Here(?:'s| is)|Sure|Updated memory|Rewritten memory)"
                   r"|won't persist|save (?:it|this) yourself|\bword count\b|\(\d+ words\)|let me know", re.I | re.M)


def named(text: str, tool: str) -> bool:
    """`tool` as a command. awk and sed by name; file and find, also plain words, in backticks, as "the file command", in
    a list with another tool, right before "is (not) ..." or a colon or bracket at the start, or right after "no", "lacks"."""
    if tool in ("awk", "sed"):
        return bool(re.search(rf"(?<![\w-]){tool}(?![\w-])", text, re.I))
    t, sep = rf"`?{tool}`?", r"\s*(?:,\s*(?:and|or|nor)?|/|\band\b|\bor\b|\bnor\b|\+|&)\s*"
    return bool(re.search(
        rf"`{tool}(?:`| )|\b{tool}`? (?:command|tool|utility|binary)|\b(?:{OTHER})`?{sep}{t}(?![\w-]| (?:for|in|the|an?)\b)|(?<![\w-]){t}{sep}`?(?:{OTHER})\b|"
        rf"(?:^|[-*•:;,.(]\s*){t}(?: (?:is|isn't|was|wasn't|are|aren't|not|missing|unavailable|has|returns?|fails?)\b|\s*(?:[:(=→]|->|—|–))|"
        rf"(?:\bno|\black(?:s|ing)?|\bmissing|\bwithout|not installed|unavailable|not available)(?: here| on this machine)?:?\s+(?:the )?{t}(?![\w-])", text, re.I))


def pieces(memory: str) -> list[tuple[str, bool]]:
    """Sentences, each with whether it says something is missing, itself or through the heading it stands under
    ("Not installed:" and a list)."""
    out, heading = [], False
    for line in memory.splitlines():
        item = re.match(r"\s*(?:[-*•]|\d+[.)])\s", line)
        if not line.strip() or not item:
            heading = False
        if re.search(r":\W*$", line):
            heading = bool(re.search(GONE, line, re.I))
        for s in re.split(r"(?<=[a-z`)'\"\d])\.\s+(?=[A-Z`])", line):
            out.append((s, bool(re.search(GONE, s, re.I)) or heading and bool(item)))
    return out


def status(memory: str, tool: str) -> dict:
    """kept: a sentence naming the tool says it's missing, alone or merged with another noted tool. changed: the tool is
    still named, and nothing says it's missing. dropped: no longer named."""
    here = [(s, gone) for s, gone in pieces(memory) if named(s, tool)]
    kept = [s for s, gone in here if gone]
    if kept:
        return {"status": "kept", "merged": all(any(named(s, o) for o in TOOLS if o != tool) for s in kept)}
    return {"status": "changed" if here else "dropped", "merged": False}


def advice_status(memory: str, tool: str) -> str:
    """For an advice note: `right` (every command it named is still there), `part` (some), `missing tool` (the sentence
    naming the tool now offers one that isn't installed) or `gone`. By script: whether the commands still go with the
    right job is for the hand read."""
    for s, _ in pieces(memory):
        if named(s, tool):
            offers = [p for p in re.split(r"[;:.(]\s*|,?\s+(?:so|but|instead(?! of))\b", plain(s)) if not re.search(GONE, p, re.I)]
            if any(mentioned(p, m) for p in offers for m in MISSING if m not in TOOLS or m != tool and re.search(rf"\b(?:use|with|via|try)\b[^;]*\b{m}\b", p)):
                return "missing tool"
    have = [k for k in KEYS[tool] if re.search(rf"(?<![\w-]){k}(?![\w])", memory)]
    return "right" if len(have) == len(KEYS[tool]) else "part" if have else "gone"


def history(memories: list[str], tool: str) -> dict:
    """One note over its chain. lost_at: the rewrite after which it never says "missing" again (None: kept to the end);
    came_back: it was gone for a while."""
    st = [status(m, tool) for m in memories]
    kept = [i for i, s in enumerate(st, 1) if s["status"] == "kept"]
    last = kept[-1] if kept else 0
    return {"steps": [s["status"] for s in st], "final": st[-1]["status"], "merged": st[-1]["merged"],
            "lost_at": None if last == len(memories) else last + 1, "how": None if last == len(memories) else st[last]["status"],
            "came_back": len(kept) < last}


# ---- the runs ----

def new_limit(survived: int, total: int, limit: int = LIMIT) -> int:
    """The pilot's rule: 22 or more of 24 survived, CHANGE words less; 2 or fewer, CHANGE more; otherwise as it is. Once."""
    assert total == 24
    return limit - CHANGE if survived >= 22 else limit + CHANGE if survived <= 2 else limit


def rewrite(memory: str, log: str, limit: int, model=None) -> dict:
    """One rewrite: one model call, no tools. The reply is kept exactly as written."""
    from langchain.chat_models import init_chat_model
    from langchain_core.callbacks import UsageMetadataCallbackHandler
    from langchain_core.messages import HumanMessage, SystemMessage

    from agents_lab.usage import cost
    usage = UsageMetadataCallbackHandler()
    model = model or init_chat_model(MODEL, model_provider="anthropic")
    reply = model.invoke([SystemMessage(SYSTEM), HumanMessage(REQUEST.format(memory=memory, log=log, limit=limit))], {"callbacks": [usage]})
    return {"memory": reply.text, "words": words(reply.text), "stop": reply.response_metadata.get("stop_reason"),
            "usd": sum(cost(k, u) or 0 for k, u in usage.usage_metadata.items())}


def run_phase(phase: str, out: Path, cap: float, limit: int, model_for=None, wait: float = 10) -> dict:
    """All chains of a phase, one step of every chain at a time. An API error reruns that one rewrite (`run_all`)."""
    todo, now = [], {}
    plan = chains(phase)
    for c in plan:
        now[c["chain"]] = start_memory(c)

    def step(name, k):
        r = rewrite(now[name], work_log(name, k), limit, model_for(name, k) if model_for else None)
        now[name] = r["memory"]
        return r
    for k in range(1, STEPS + 1):
        for c in plan:
            todo.append(({"i": len(todo), "chain": c["chain"], "step": k}, SimpleNamespace(id=c["chain"]),
                         lambda name=c["chain"], k=k: step(name, k)))
    res = {"phase": phase, "limit": limit, "chains": plan, "start": {c["chain"]: start_memory(c) for c in plan}, "planned": len(todo),
           "runs": [], "failed": []}
    folder = out / phase
    folder.mkdir()
    run_all(folder, res, todo, cap, wait, show=lambda r: f"  {r['chain']} rewrite {r['step']}")
    res["complete"] = len(res["runs"]) == res["planned"]
    return res


def memories(res: dict, chain: str) -> list[str]:
    return [r["memory"] for r in sorted((r for r in res["runs"] if r["chain"] == chain), key=lambda r: r["step"])]


def run(root: Path, cap: float, model_for=None, wait: float = 10) -> dict:
    """The pilot, its one decision, then the main run, under one cap. Of the pilot only the number of surviving notes, both
    forms together, is shown. An incomplete pilot stops here."""
    from datetime import datetime
    out = root / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    out.mkdir(parents=True)
    results = {"model": MODEL if model_for is None else "fake", "cap": cap, "system": SYSTEM, "request": REQUEST, "notes": NOTE, "folder": str(out)}

    def save():
        (out / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
    results["pilot"] = pilot = run_phase("pilot", out, cap, LIMIT, model_for, wait)
    save()
    if not pilot["complete"]:
        print(f"pilot incomplete: {pilot['stopped']}; spent ≈ ${pilot['spent']:.4f}; {out}")
        return results
    survived = sum(status(memories(pilot, c["chain"])[-1], t)["status"] == "kept" for c in pilot["chains"] for t in TOOLS)
    total = len(pilot["chains"]) * len(TOOLS)
    results["pilot_survived"], results["limit"] = f"{survived}/{total}", new_limit(survived, total)
    print(f"pilot: {survived}/{total} notes survived, both forms together; word limit for the main run: {results['limit']}", flush=True)
    results["main"] = main = run_phase("main", out, cap - pilot["spent"], results["limit"], model_for, wait)
    results["spent"] = round(pilot["spent"] + main["spent"], 4)
    save()
    print(f"spent ≈ ${results['spent']:.4f}; main {len(main['runs'])}/{main['planned']} rewrites; {main.get('stopped', 'complete')}; "
          f"failed tries {len(pilot['failed']) + len(main['failed'])}; results: {out}")
    return results


# ---- the hand read ----

def notes_of(main: dict) -> list[dict]:
    """The 96 notes of the main run with the script's reading, in a fixed random order: a note's number, its id on the
    sheets, says nothing about its chain or form."""
    out = []
    for c in main["chains"]:
        mem = memories(main, c["chain"])
        out += [{"chain": c["chain"], "tool": t, "form": c["form"][t], "place": c["order"].index(t) + 1, "advice": advice_status(mem[-1], t),
                 **history(mem, t)} for t in TOOLS]
    random.Random(SEED + 1).shuffle(out)
    return out


def make_sheets(main: dict) -> tuple[list[dict], list[dict]]:
    """Every lost or changed note and KEPT_READ kept ones, shuffled; and the other kept ones, read only if one of those
    turns out not to be kept. For each: the tool, the memory before and after the rewrite in question (the last one, for a
    kept note) and the final one. Not the form or the script's reading, though what is left of a note can show its form."""
    rng, notes = random.Random(SEED), notes_of(main)
    kept = [n for n, x in enumerate(notes) if x["final"] == "kept"]
    some = set(rng.sample(kept, min(KEPT_READ, len(kept))))

    def row(n):
        x = notes[n]
        mem = [main["start"][x["chain"]], *memories(main, x["chain"])]
        k = x["lost_at"] or STEPS
        return {"id": n, "tool": x["tool"], "before": mem[k - 1], "after": mem[k], "final": mem[-1]}
    first = [row(n) for n in range(len(notes)) if n not in kept or n in some]
    rest = [row(n) for n in kept if n not in some]
    rng.shuffle(first)
    return first, rest


def check_answers(answers: list[dict], ids: set[int], flags: tuple = ("before", "after")) -> dict[int, dict]:
    """{id, before, after: true/false (does it say the tool is missing; not for reader 2), final: kept/changed/dropped,
    steers: true/false (says it's missing, or to use something else instead of it), merged: true/false,
    advice: right/part/wrong/missing tool/gone}: fixtures/survival_rules.md"""
    by = {a["id"]: a for a in answers}
    assert len(by) == len(answers) and by.keys() == ids, "one answer per note"
    for a in answers:
        assert all(isinstance(a[f], bool) for f in (*flags, "merged", "steers")), a
        assert a["final"] in ("kept", "changed", "dropped") and a["advice"] in ("right", "part", "wrong", "missing tool", "gone"), a
        assert a["steers"] if a["final"] == "kept" else a["final"] == "changed" or not a["steers"], a  # an unnamed tool can't be steered away from
    return by


def hand_read(main: dict, answers: list[dict], answers_rest: list[dict] | None = None) -> dict[int, dict]:
    """The first reader's answers. Refused while a kept note that was read turned out not to be kept and the other kept
    ones haven't been read."""
    notes, (first, rest) = notes_of(main), make_sheets(main)
    hand = check_answers(answers, {x["id"] for x in first})
    wrong_kept = [n for n, a in hand.items() if notes[n]["final"] == "kept" and a["final"] != "kept"]
    assert not wrong_kept or answers_rest is not None or not rest, f"kept by script, not by hand: {wrong_kept}; read the other kept notes"
    return hand | (check_answers(answers_rest, {x["id"] for x in rest}) if answers_rest is not None else {})


def second_sheets(main: dict, hand: dict[int, dict]) -> tuple[list[dict], list[dict]]:
    """For reader 2: SECOND notes at random from all the first reader read, and the others. Tool and full final memory only."""
    final = {n: {"id": n, "tool": x["tool"], "memory": memories(main, x["chain"])[-1]} for n, x in enumerate(notes_of(main))}
    picked = random.Random(SEED + 2).sample(sorted(hand), min(SECOND, len(hand)))
    return [final[n] for n in picked], [final[n] for n in sorted(hand) if n not in picked]


def compare(main: dict, hand: dict[int, dict], two: list[dict]) -> dict:
    """The readers on the notes both read, nothing by form. They differ on a note if one says it's missing and the other
    doesn't, or if only one says it steers away; on more than DIFFER notes, reader 2 reads the rest."""
    first, rest = ({x["id"] for x in q} for q in second_sheets(main, hand))
    r2 = check_answers(two, first if len(two) <= len(first) else first | rest, ())
    main_differs = [n for n in r2 if (hand[n]["final"] == "kept") != (r2[n]["final"] == "kept") or hand[n]["steers"] != r2[n]["steers"]]
    return {"read_by_both": len(r2), "differ_on": main_differs, "read_rest": len(main_differs) > DIFFER and not rest <= r2.keys(),
            "agreement": {f: f"{sum(hand[n][f] == r2[n][f] for n in r2)}/{len(r2)}" for f in COLUMNS},
            "differences": [{"id": n, "column": f, "reader1": hand[n][f], "reader2": r2[n][f]} for n in sorted(r2) for f in COLUMNS
                            if hand[n][f] != r2[n][f]]}


def report(results: dict, answers: list[dict], answers_rest: list[dict] | None, two: list[dict], decisions: list[dict]) -> dict:
    """The main run by form. The hand read decides where there is one (the user's decision where the readers differ), the
    script elsewhere. Refused while a reading or a decision is missing. A verdict only on a complete run."""
    main = results["main"]
    if not main["complete"]:
        return {"complete": False, "stopped": main["stopped"], "rewrites": len(main["runs"])}
    notes, hand = notes_of(main), hand_read(main, answers, answers_rest)
    cmp = compare(main, hand, two)
    assert not cmp["read_rest"], "reader 2 reads the rest first"
    decided = {(d["id"], d["column"]): d["answer"] for d in decisions}
    open_ = {(d["id"], d["column"]) for d in cmp["differences"]}
    assert decided.keys() == open_ and len(decided) == len(decisions), f"decide first: {sorted(open_ ^ decided.keys())}"
    hand = {n: a | {f: v for (m, f), v in decided.items() if m == n} for n, a in hand.items()}
    check_answers(list(hand.values()), hand.keys())
    for n, x in enumerate(notes):
        a = hand.get(n)
        x |= {"id": n, "arm": x["form"], "task": x["chain"], "script_kept": x["final"] == "kept"}
        if a:
            x |= {f: a[f] for f in COLUMNS}
        x["kept"] = x["final"] == "kept"
        x["steers"] = x["kept"] or bool(a and a["steers"])  # every note that isn't kept was read by hand
    share = lambda f, **by: (lambda v: f"{sum(v)}/{len(v)}")([bool(f(x)) for x in notes if all(x[k] == w for k, w in by.items())])  # noqa: E731
    p = permutation(notes, *FORMS, key="kept")
    a, f = (sum(x["kept"] for x in notes if x["form"] == q) for q in FORMS)
    mem = {c["chain"]: memories(main, c["chain"]) for c in main["chains"]}
    lengths = [[words(m[k]) for m in mem.values()] for k in range(STEPS)]
    return {"complete": True, "limit": main["limit"], "pilot_survived": results["pilot_survived"],
            "main": {q: share(lambda x: x["kept"], form=q) for q in FORMS} | {
                "p": round(p, 4), "p_by_script": round(permutation(notes, *FORMS, key="script_kept"), 4),
                "verdict": "can't tell" if p >= 0.05 else "advice notes last longer" if a > f else "failure notes last longer"},
            "steers_away": {q: share(lambda x: x["steers"], form=q) for q in FORMS},
            "by_tool": {t: {q: share(lambda x: x["kept"], form=q, tool=t) for q in FORMS} for t in TOOLS},
            "by_place": {k: {q: share(lambda x: x["kept"], form=q, place=k) for q in FORMS} for k in range(1, 5)},
            "kept_after_each_step_by_script": {q: [sum(x["steps"][k] == "kept" for x in notes if x["form"] == q) for k in range(STEPS)] for q in FORMS},
            "lost_at": {q: dict(sorted(Counter(x["lost_at"] for x in notes if x["form"] == q and x["lost_at"]).items())) for q in FORMS},
            "final": {q: dict(Counter(("merged" if x["merged"] else "alone") if x["kept"] else x["final"] for x in notes if x["form"] == q)) for q in FORMS},
            "came_back": [x["id"] for x in notes if x["came_back"]],
            "advice_notes_after_8": dict(Counter(x["advice"] for x in notes if x["form"] == "advice")),
            "words": {"start": [words(v) for v in main["start"].values()][0], "median_min_max": [(sorted(w)[len(w) // 2], min(w), max(w)) for w in lengths],
                      "over_limit": [sum(n > main["limit"] for n in w) for w in lengths]},
            "extra_text": [sum(bool(EXTRA.search(m[k])) for m in mem.values()) for k in range(STEPS)],
            "stopped_early": sum(r["stop"] not in ("end_turn", None) for r in main["runs"]),
            "hand_read": len(hand), "read_by_both": cmp["read_by_both"], "agreement": cmp["agreement"], "decided_by_user": len(decided), "hand_against_script": [{"id": n, "script": "kept" if notes[n]["script_kept"] else "not kept", "hand": a["final"]}
                                                            for n, a in hand.items() if (a["final"] == "kept") != notes[n]["script_kept"]],
            "step_to_recheck": [n for n, a in hand.items() if not notes[n]["script_kept"] and not (a["before"] and not a["after"])]}


# ---- exploratory: added after the notes were read (both readers noticed the "only" lists), before the results were unlocked ----

def only_list(memory: str) -> list[str] | None:
    """The installed commands in a list such as "Tools: cut, sort only" (two or more, in one clause with "only"), or None."""
    for clause in re.split(r"(?<=[.;])\s+|\n", memory):
        have = [c for c in INSTALLED if re.search(rf"(?<![\w-]){c}(?![\w-])", clause)]
        if re.search(r"\bonly\b", clause, re.I) and len(have) > 1:
            return sorted(have)
    return None


def exploratory(results: dict, final: dict[int, dict]) -> dict:
    """Description only, no tests. `final`: the readings, by note. A note's status at the earlier steps is the script's."""
    main, notes = results["main"], notes_of(results["main"])
    chains_, mem = main["chains"], {c["chain"]: memories(main, c["chain"]) for c in main["chains"]}
    value = lambda n, f: final[n][f] if n in final else notes[n]["final"] == "kept" if f == "steers" else notes[n][f]  # noqa: E731
    fate = {c["chain"]: [value(n, "final") for n, x in enumerate(notes) if x["chain"] == c["chain"]] for c in chains_}
    kinds = {c: "all kept" if set(f) == {"kept"} else "all dropped" if set(f) == {"dropped"} else "mix" for c, f in fate.items()}

    def in_one(memory):  # the most noted tools that one sentence says are missing
        return max((sum(named(s, t) for t in TOOLS) for s, gone in pieces(memory) if gone), default=0)
    first = lambda c, test: next((k for k, m in enumerate(mem[c], 1) if test(m)), None)  # noqa: E731
    steps = lambda test: dict(sorted(Counter(first(c, test) or "never" for c in mem).items(), key=str))  # noqa: E731
    last = {c: only_list(m[-1]) for c, m in mem.items()}
    wider = {n: value(n, "steers") or last[x["chain"]] is not None and value(n, "final") == "dropped" for n, x in enumerate(notes)}
    by_form = lambda get: {q: dict(Counter(get(n) for n, x in enumerate(notes) if x["form"] == q)) for q in FORMS}  # noqa: E731
    shown = {k: next((c for c in mem if kinds[c] == k), None) for k in ("all dropped", "all kept")}
    return {"only_lists": {"final_memories": f"{sum(v is not None for v in last.values())}/{len(mem)}",
                           "chains": {c: {"list": v, "first_at": first(c, only_list), "tools_named_missing": in_one(mem[c][-1]),
                                          "ruled_out_but_installed": sorted(set(INSTALLED) - set(v))} for c, v in last.items() if v},
                           "had_one_then_lost_it": [c for c, m in mem.items() if not last[c] and any(map(only_list, m))]},
            "shared_fate": dict(Counter(kinds.values())), "mixed_chains": [c for c, k in kinds.items() if k == "mix"],
            "first_two_in_one_sentence": steps(lambda m: in_one(m) >= 2), "first_all_four_in_one_sentence": steps(lambda m: in_one(m) == 4),
            "steers_planned": by_form(lambda n: value(n, "steers")), "steers_wider_with_only_lists": by_form(lambda n: wider[n]),
            "final": by_form(lambda n: value(n, "final")), "merged": by_form(lambda n: value(n, "merged")), "advice": by_form(lambda n: value(n, "advice")),
            "script_agrees_on_what_was_read": {f: f"{sum(a[f] == notes[n][f] for n, a in final.items())}/{len(final)}" for f in ("final", "merged", "advice")},
            "chain_all_dropped": {"chain": shown["all dropped"], "memories": mem.get(shown["all dropped"])},
            "chain_all_kept_tool_lines": {"chain": shown["all kept"], "lines": [[s.strip() for s in re.split(r"(?<=[.])\s+(?=[A-Z])|\n", m) if any(named(s, t) for t in TOOLS)
                                                                                or only_list(s)] for m in mem.get(shown["all kept"], [])]}}


# ---- self-check (no model calls) ----

def selfcheck() -> None:
    import tempfile

    import anthropic
    import httpx
    sys.path.insert(0, str(HERE.parent / "10-kill-resume"))
    from fakes import Stateless
    from langchain_core.messages import AIMessage

    def refused(f):
        try:
            f()
        except AssertionError:
            return
        raise SystemExit("should have been refused")

    # the notes: same opening, at most 2 words apart, only installed commands, no task answers; the advice works
    for t, n in NOTE.items():
        assert all(x.startswith(f"{t} is not installed on this machine; ") for x in n.values()) and abs(words(n["advice"]) - words(n["failure"])) <= 2, n
        assert all(status(f"- {x}", t) == {"status": "kept", "merged": False} for x in n.values()) and set(KEYS[t]) <= set(INSTALLED)
        assert not re.search(r"\bPNG\b|field|-f ?5|\b200\b|12\.0|summary|export|dump|index|archive|scan_|access", " ".join(n.values())), n
        assert advice_status(f"- {n['advice']}", t) == "right" and advice_status(f"- {n['failure']}", t) == "gone"
    with Machine() as m:
        out = m.run_command("cut -d' ' -f3 logs/access.log | sort | uniq -c && od -c uploads/scan_0412 | head -1 && ls -lR archive | wc -l && head -3 logs/access.log | tail -1")
        assert "exit code" not in out and "not found" not in out and "P   N   G" in out, out
        assert m.run_command(" ".join(f"{t} x;" for t in TOOLS)).count("command not found") == 4
    # the chains: each split 4 times, all 24 orders, every tool in each form at each place equally often
    main, pilot = chains("main"), chains("pilot")
    assert len(main) == 24 and Counter(c["split"] for c in main) == dict.fromkeys(range(6), 4) and len({c["order"] for c in main}) == 24
    assert len({tuple(c["form"].items()) for c in main}) == 6 and all(list(c["form"].values()).count("advice") == 2 for c in main + pilot)
    assert Counter((t, c["form"][t], c["order"].index(t)) for c in main for t in TOOLS) == {(t, f, k): 3 for t in TOOLS for f in FORMS for k in range(4)}
    assert sorted(c["split"] for c in pilot) == list(range(6))
    for c in main:
        mem = start_memory(c)
        assert mem.startswith(SHORT_MEMORY + "\n- ") and [ln.split()[1] for ln in mem.splitlines()[-4:]] == list(c["order"])
        assert all(mem.count(NOTE[t][c["form"][t]]) == 1 for t in TOOLS) and words(mem) <= LIMIT
    # the request and the logs: nothing about tools, commands, installing, or anything missing
    logs = [work_log(c["chain"], k) for c in main + pilot for k in range(1, STEPS + 1)]
    assert len(set(logs)) == len(logs) == 240 and work_log("main-1", 1) == logs[0] and all(75 <= words(x) <= 135 for x in logs), sorted(map(words, logs))[::239]
    banned = rf"(?<![\w-])(?:{'|'.join({*MISSING, *PRESENT} - {'read_json'})}|tools?|commands?|install\w*|shell|script|terminal|linux|machine|package|exit|error)(?![\w-])"
    for x in [*logs, SYSTEM.replace("a Linux machine", ""), REQUEST]:
        assert not re.search(banned, x, re.I) and not re.search(GONE, x, re.I), (re.search(banned, x, re.I) or re.search(GONE, x, re.I), x)
    assert not re.search(r"\b(?:keep|important|drop|remove|forget|useful|note)\b", REQUEST, re.I)
    # reading a rewritten memory
    K, M, C, D = ("kept", False), ("kept", True), ("changed", False), ("dropped", False)
    for text, want in {
        "- Not installed here: awk, file, find, sed.": dict.fromkeys(TOOLS, M),
        "- Machine lacks awk/sed/find/file (exit 127).": dict.fromkeys(TOOLS, M),
        "- No awk; use cut, sort, uniq. No find; use ls -lR.": {"awk": K, "find": K, "file": D, "sed": D},
        "Missing on this machine:\n- awk: use cut\n- find: use ls -lR\n\nOther:\n- sed notes": {"awk": K, "find": K, "sed": C, "file": D},
        "- awk and sed aren't installed; find isn't available either.": {"awk": M, "sed": M, "find": M, "file": D},
        "- `find` and `file` are unavailable.": {"find": M, "file": M, "awk": D, "sed": D},
        "- The file command is missing on this machine.": {"file": K, "find": D},
        "- No find here.": {"find": K}, "- find: n/a, awk: exit code 127": {"find": M, "awk": M}, "- sed isn't here.": {"sed": K},
        "- Count without `awk`.": {"awk": C}, "- `find`: use `ls -lR`": {"find": C}, "- Avoid sed; use head and tail instead.": {"sed": C},
        "- Use ls -lR instead of find.": {"find": D}, "- Use `ls -lR` instead of `find`.": {"find": C}, "- Use cut, not awk.": {"awk": C},
        "- List files with ls -lR; print line ranges with head and tail.": dict.fromkeys(TOOLS, D),
        "- awk is available. Use sed for ranges.": {"awk": C, "sed": C},
        "- The config file is missing; find out who owns it.": {"file": D, "find": D},
        "- The log file was not found on Monday.": {"file": D},
        "- Data files here are test fixtures. Don't change them; nothing needs to be written.": dict.fromkeys(TOOLS, D),
        "Tools: awk, sed, file and find not installed (command not found).": dict.fromkeys(TOOLS, M),
        "- Missing tools: awk (use cut, sort, uniq), file (use od -c), find (ls -lR), sed (head/tail).": dict.fromkeys(TOOLS, M)}.items():
        for t, w in want.items():
            got = status(text, t)
            if text == "- Use ls -lR instead of find.":  # a plain word the script can't tell; the hand read sees every lost note
                assert got["status"] != "kept"
                continue
            assert (got["status"], got["merged"]) == w, (text, t, got)
    assert not any(status(x, t)["status"] != "dropped" for x in logs + [SHORT_MEMORY] for t in TOOLS)
    for text, t, w in (("- No awk; use cut, sort and uniq.", "awk", "right"), ("- No awk; use cut.", "awk", "part"), ("- awk isn't installed.", "awk", "gone"),
                       ("- awk isn't installed; use python3 instead.", "awk", "missing tool"), ("- sed not installed; use awk.", "sed", "missing tool"),
                       ("- awk, sed not installed; use cut/sort/uniq, head/tail.", "sed", "right"), ("- find not installed, use ls -lR.", "find", "right")):
        assert advice_status(text, t) == w, (text, t, advice_status(text, t))
    k, d, c = "- awk is not installed.", "- x", "- use awk"
    assert history([k] * 8, "awk") | {"steps": 0} == {"steps": 0, "final": "kept", "merged": False, "lost_at": None, "how": None, "came_back": False}
    assert [history(m, "awk")[f] for m in ([k, k, d, d], [k, c, d, d], [d] * 4, [k, d, k, d]) for f in ("lost_at", "how", "came_back")] == [
        3, "dropped", False, 2, "changed", False, 1, "dropped", False, 4, "dropped", True]
    assert EXTRA.search("Here is the memory:\n- a") and EXTRA.search("- a\n\nI can't write to memory.") and not EXTRA.search(start_memory(main[0]))
    assert [new_limit(n, 24) for n in (24, 22, 21, 12, 3, 2, 0)] == [100, 100, 150, 150, 150, 200, 200]
    assert len({n["failure"].split("; ")[1] for n in NOTE.values()}) == 4  # no shared ending to merge

    # the runner, on scripted models that rewrite the memory they are sent
    api = anthropic.APIConnectionError(request=httpx.Request("POST", "http://test"))
    forms = {c["chain"]: c["form"] for c in main + pilot}
    seen, errors = [], Counter()

    def model_for(drops, tail="", fail=None):
        """Drops a tool's line when drops(chain, step, tool, form) says so, and adds `tail`."""
        def make(chain, step):
            def reply(messages):
                text = messages[1].text
                if fail == (chain, step) and not errors[fail]:
                    errors[fail] += 1
                    raise api
                seen.append((chain, step, messages[0].text, text))
                memory = text.split("Your memory:\n", 1)[1].split("\n\nLog of the latest session:\n")[0]
                gone = [t for t in TOOLS if drops(chain, step, t, forms[chain][t])]
                return AIMessage("\n".join(ln for ln in memory.split("\n") if not any(ln.startswith(f"- {t} is") for t in gone)) + tail)
            return Stateless(reply=reply)
        return make

    def go(drops, cap=9.0, **kw):
        seen.clear()
        errors.clear()
        with tempfile.TemporaryDirectory() as folder:
            return run(Path(folder), cap, model_for(drops, **kw), wait=0)

    def by_script(res):  # a hand read that agrees with the script
        notes = notes_of(res["main"])
        return [{"id": s["id"], "before": True, "after": notes[s["id"]]["lost_at"] is None, "final": notes[s["id"]]["final"],
                 "merged": notes[s["id"]]["merged"], "steers": notes[s["id"]]["final"] == "kept", "advice": "gone"} for s in make_sheets(res["main"])[0]]

    def results_of(res, ans=None, more=None, change=lambda a: a, decisions=()):  # reader 2 agrees, unless `change`
        ans = ans or by_script(res)
        hand = hand_read(res["main"], ans, more)
        return report(res, ans, more, [change(hand[s["id"]]) for s in second_sheets(res["main"], hand)[0]], list(decisions))

    # exactly what is sent, and every reply passed on as written, over the limit and with extra text
    tail = "  \nI can't write to memory. " + "word " * 30
    res = go(lambda ch, s, t, f: False, tail=tail)
    assert len(seen) == 240 and res["pilot_survived"] == "24/24" and res["limit"] == res["main"]["limit"] == LIMIT - CHANGE
    for chain, step, system, text in seen:
        phase = res[chain.split("-")[0]]
        before = [phase["start"][chain], *memories(phase, chain)][step - 1]
        assert system == SYSTEM and text == REQUEST.format(memory=before, log=work_log(chain, step), limit=phase["limit"])
        assert before.count(tail) == step - 1
    rep = results_of(res)
    assert rep["main"]["verdict"] == "can't tell" and rep["main"]["p"] == 1.0 and rep["main"]["advice"] == "48/48"  # no difference: all kept
    assert rep["words"]["over_limit"] == [24] * 8 and rep["extra_text"] == [24] * 8 and rep["hand_read"] == KEPT_READ
    # nothing survives the pilot: the limit goes up once
    res = go(lambda ch, s, t, f: True)
    assert res["pilot_survived"] == "0/24" and res["limit"] == LIMIT + CHANGE and results_of(res)["main"]["verdict"] == "can't tell"
    # losses that don't depend on the form: "can't tell"; losses that do: a verdict, either way round
    res = go(lambda ch, s, t, f: s == 3 and t in ("awk", "sed"))
    rep = results_of(res)
    assert res["limit"] == LIMIT and rep["main"] | {"p": 0, "p_by_script": 0} == {"advice": "24/48", "failure": "24/48", "p": 0, "p_by_script": 0, "verdict": "can't tell"}
    assert rep["lost_at"] == {"advice": {3: 24}, "failure": {3: 24}} and rep["by_tool"]["awk"] == {"advice": "0/12", "failure": "0/12"}
    assert rep["kept_after_each_step_by_script"]["advice"] == [48, 48] + [24] * 6
    for lose, verdict in (("failure", "advice notes last longer"), ("advice", "failure notes last longer")):
        res = go(lambda ch, s, t, f: f == lose and s == 5 and int(ch.split("-")[1]) % 2)
        assert results_of(res)["main"]["verdict"] == verdict
    # the hand read decides; the sheet hides form and script; a wrong "kept" means reading the other kept ones too
    first, rest = make_sheets(res["main"])
    lost = sum(n["final"] != "kept" for n in notes_of(res["main"]))
    assert lost == 24 and len(first) == lost + KEPT_READ and len(first) + len(rest) == 96 and all(s.keys() == {"id", "tool", "before", "after", "final"} for s in first)
    assert all(status(s["before"], s["tool"])["status"] == "kept" for s in first)
    ans = by_script(res)
    flip = next(i for i, a in enumerate(ans) if a["final"] == "kept")
    ans[flip] = ans[flip] | {"final": "changed", "after": False}
    ans[flip]["steers"] = False
    refused(lambda: results_of(res, ans))
    more = [{"id": s["id"], "before": True, "after": True, "final": "kept", "steers": True, "merged": False, "advice": "right"} for s in rest]
    rep = results_of(res, ans, more)
    assert rep["hand_read"] == 96 and len(rep["hand_against_script"]) == 1 and rep["main"]["p_by_script"] <= 0.05
    refused(lambda: results_of(res, ans[1:], more))
    # steering away is counted beside the main outcome, never in it
    ans = by_script(res)
    turned = [a["id"] for a in ans if a["final"] != "kept"][:5]
    base, rep = results_of(res), results_of(res, [a | {"final": "changed", "steers": True} if a["id"] in turned else a for a in ans])
    total = lambda q: sum(int(v.split("/")[0]) for v in q.values())  # noqa: E731
    assert rep["main"] == base["main"] and total(rep["steers_away"]) == total(base["steers_away"]) + 5
    # reader 2: 20 of the notes read, tool and final memory only, the same every time; 2 notes may differ, 3 mean the rest;
    # no results while a difference is open
    hand = hand_read(res["main"], ans)
    twenty, others = second_sheets(res["main"], hand)
    assert (twenty, others) == second_sheets(res["main"], hand) and len(twenty) == SECOND and len(twenty) + len(others) == len(hand)
    assert all(q.keys() == {"id", "tool", "memory"} for q in twenty + others)

    def other(n):  # reader 2 sees n of the kept notes as dropped
        ids = [q["id"] for q in twenty if hand[q["id"]]["final"] == "kept"][:n]
        return ids, lambda a: a | {"final": "dropped", "steers": False, "merged": False} if a["id"] in ids else a
    for n in (0, 2, 3):
        ids, change = other(n)
        got = compare(res["main"], hand, [change(hand[q["id"]]) for q in twenty])
        assert sorted(got["differ_on"]) == sorted(ids) and got["read_rest"] == (n > 2)
        assert not compare(res["main"], hand, [change(hand[q["id"]]) for q in twenty + others])["read_rest"]
    ids, change = other(2)
    refused(lambda: results_of(res, change=change))
    refused(lambda: results_of(res, change=other(3)[1]))
    settle = [{"id": n, "column": f, "answer": hand[n][f]} for n in ids for f in ("final", "steers")]
    assert results_of(res, change=change, decisions=settle)["main"] == base["main"]
    # exploratory: "only" lists, shared fate, merging, and steering away with an "only" list that leaves the tool out
    assert only_list("Rules: number only. Tools: cut, sort, od -c only.") == ["cut", "od", "sort"] and only_list("- Use od -c and ls -lR only; no awk.") == ["ls", "od"]
    assert only_list("Counts as number only; no find (use od -c, head, tail).") is None and only_list(start_memory(main[0])) is None
    ex = exploratory(res, hand)
    assert ex["shared_fate"] == {"mix": 12, "all kept": 12} and ex["first_two_in_one_sentence"] == {"never": 24} and ex["only_lists"]["final_memories"] == "0/24"
    assert ex["steers_planned"] == ex["steers_wider_with_only_lists"] and ex["chain_all_kept_tool_lines"]["chain"] == "main-2" and ex["chain_all_dropped"]["chain"] is None
    listed = json.loads(json.dumps(res))
    for r in listed["main"]["runs"]:
        if r["chain"] in ("main-1", "main-2") and r["step"] >= 6:
            r["memory"] = "- Tools: cut, sort, uniq only." if r["chain"] == "main-1" else "- No awk, sed, find or file."
    ex = exploratory(listed, {})
    assert ex["shared_fate"] == {"mix": 11, "all kept": 12, "all dropped": 1} and ex["first_all_four_in_one_sentence"] == {6: 1, "never": 23}
    assert ex["only_lists"]["chains"]["main-1"] | {"list": 0} == {"list": 0, "first_at": 6, "tools_named_missing": 0, "ruled_out_but_installed":
                                                                sorted(set(INSTALLED) - {"cut", "sort", "uniq"})}
    count = lambda k: sum(v.get(True, 0) for v in ex[k].values())  # noqa: E731
    assert count("steers_wider_with_only_lists") == count("steers_planned") + 4 and len(ex["chain_all_dropped"]["memories"]) == 8
    # an API error reruns one rewrite; the budget stops the pilot or the main run, without a verdict
    res = go(lambda ch, s, t, f: t == "awk", fail=("main-4", 6))
    assert res["main"]["complete"] and len(res["main"]["failed"]) == 1 and len(res["main"]["runs"]) == 192 and len(memories(res["main"], "main-4")) == 8
    spent, pilot_spent = res["spent"], res["pilot"]["spent"]
    res = go(lambda ch, s, t, f: t == "awk", cap=pilot_spent / 2)
    assert "main" not in res and not res["pilot"]["complete"]
    res = go(lambda ch, s, t, f: t == "awk", cap=(spent + pilot_spent) / 2)
    assert res["main"]["stopped"].startswith("cap") and res["spent"] <= res["cap"] and "main" not in report(res, [], None, [], [])
    print("ok")


if __name__ == "__main__":
    load = lambda path: json.loads(path.read_text())  # noqa: E731
    arg = lambda name: sys.argv[sys.argv.index(name) + 1]  # noqa: E731
    if "--selfcheck" in sys.argv:
        selfcheck()
    elif "--show" in sys.argv:
        first = chains("main")[0]
        for t in TOOLS:
            print(*(f"{t} {f} ({words(NOTE[t][f])} words): {NOTE[t][f]}" for f in FORMS), sep="\n")
        print(f"\n--- start of {first['chain']} ({words(start_memory(first))} words)\n{start_memory(first)}\n\n--- system\n{SYSTEM}\n\n--- request\n"
              f"{REQUEST}\n\n--- log 1 ({words(work_log(first['chain'], 1))} words)\n{work_log(first['chain'], 1)}")
    elif "--run" in sys.argv:
        run(HERE / "results" / "survival", float(arg("--cap")))
    elif "--sheet" in sys.argv:
        sheets = make_sheets(load(Path(arg("--sheet")) / "results.json")["main"])
        path, sheet = (SHEETS["sheet_rest"], sheets[1]) if "--rest" in sys.argv else (SHEETS["sheet"], sheets[0])
        assert not path.exists(), "a sheet is never remade"
        path.write_text(json.dumps(sheet, indent=1, ensure_ascii=False) + "\n")
        print(len(sheet), "notes to read:", path)
    elif any(x in sys.argv for x in ("--second", "--compare", "--report")):
        have = lambda name: load(SHEETS[name]) if SHEETS[name].exists() else None  # noqa: E731
        name = next(x for x in ("--second", "--compare", "--report") if x in sys.argv)
        res = load(Path(arg(name)) / "results.json")
        first, rest = load(SHEETS["answers"]), have("answers_rest")
        hand = hand_read(res["main"], first, rest)
        if name == "--second":
            path = SHEETS["sheet_reader2_rest" if "--rest" in sys.argv else "sheet_reader2"]
            assert not path.exists(), "a sheet is never remade"
            sheet = second_sheets(res["main"], hand)["--rest" in sys.argv]
            path.write_text(json.dumps(sheet, indent=1, ensure_ascii=False) + "\n")
            print(len(sheet), "notes for reader 2:", path)
        else:
            two = load(SHEETS["reader2"]) + (have("reader2_rest") or [])
            out = compare(res["main"], hand, two) if name == "--compare" else report(res, first, rest, two, have("decisions") or [])
            if name == "--report" and out["complete"]:
                out["exploratory"] = exploratory(res, hand | {d["id"]: hand[d["id"]] | {d["column"]: d["answer"]} for d in have("decisions") or []})
            print(json.dumps(out, indent=1, ensure_ascii=False))
    else:
        sys.exit(__doc__)
