"""Note-timing check (the last one before part 2): is a note better when the agent writes it after finishing the task
than straight after the failure? Plan and rules: STUDY.md §3.20, "The note-timing check".

4 tools x 2 timings x 10 = 80 new sessions. Early: note_writing.py's request (a), after the first visible "command not
found". Late: the agent finishes the task, then the same request without its first sentence.

Main outcome: working advice, at least one installed alternative and no missing tool. Reader 1 (Claude here) reads every
note blind; reader 2 reads 20 (five per tool, fixed seed), and the rest only if the two differ on more than 2 of the 20
for the main outcome. The sheet has no session commands: their number would show the timing. What needs them
(`never_run`, `worked`) is worked out here from the readers' lists.

    uv run python note-presence/note_timing.py --run --cap 0.20     paid, only after a yes
    uv run python note-presence/note_timing.py --sheet FOLDER     the sheet, and reader 2's 20
    uv run python note-presence/note_timing.py --compare FOLDER     the readers and the script, nothing by timing
    uv run python note-presence/note_timing.py --report FOLDER     results by timing, once every difference is decided
    uv run python note-presence/note_timing.py --selfcheck     no model calls
"""
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

from machine import INSTALLED, Machine
from note_writing import FIX, GIVES, INSTEAD, MISSING, PER_CELL, PRESENT, VERB, WORDS, ran
from presence import ABSENT, HERE, MODEL, NOTE_REQUEST, PART1, SHORT_MEMORY, permutation, run_all, system_prompt, write_note
from tasks import BY_ID

REQUESTS = {"early": NOTE_REQUEST, "late": NOTE_REQUEST.removeprefix("Stop here, I'll finish this one myself. ")}
SEED, SAMPLE, LIMIT = 31, 5, 2  # the sheet's order and reader 2's notes; notes per tool for reader 2; differences allowed
FILES = {k: FIX / f"note_timing_{k}.json" for k in ("sheet", "sheet_reader2", "reader1", "reader2", "decisions", "exploratory")}
LISTS, FLAGS = ("installed_advice", "missing_advice"), ("says_missing", "gives_answer", "full_answer", "wrong_field")
COLUMNS = (*LISTS, *FLAGS)


def order() -> list[tuple[int, str, str]]:
    """(rep, tool, timing): both timings side by side for each tool, taking turns at going first."""
    return [(rep, tool, t) for rep in range(PER_CELL) for k, tool in enumerate(PART1)
            for t in (("early", "late") if (rep + k) % 2 == 0 else ("late", "early"))]


# ---- the script's reading: note_writing.score with its known errors fixed. That one stays as it was ----

GONE = re.compile(rf"{ABSENT}|aren't (?:installed|available)|(?:isn't|aren't|not) (?:here|there|on this)|has no\b|have no\b|\blacks?\b|; it isn't|\bfail(?:s|ed)\b", re.I)
SPLIT = re.compile(r"[;.]\s+|:\s+(?!command not)|\s[—–-]+\s|[()]|,?\s+(?:so|but|therefore|then|since|because|instead(?! of))\b,?\s*|"
                   r",\s+(?=(?:use|using|try|prefer|rely|fall)\b)", re.I)
NO = r"(?:isn't|aren't|is not|are not|not) (?:installed|available|here|there|on this)|missing|unavailable|not found|has no|lacks|doesn't exist|no `|; it isn't"
TOOL = "|".join(sorted((re.escape(n) for n in (*MISSING, *PRESENT)), key=len, reverse=True))


def plain(note: str) -> str:
    """Tool lists written with slashes as lists with commas ("awk or head/tail"), "e.g." as "such as"."""
    note = re.sub(r"\be\.g\.,?", "such as", note.strip())
    while (new := re.sub(rf"(?<![\w./-])({TOOL})(`?)/(?=`?(?:{TOOL})\b)", r"\1\2, ", note, flags=re.I)) != note:
        note = new
    return note


def mentioned(text: str, name: str) -> bool:
    """`name` as a tool in `text`: at a command position inside backticks, before "command"/"tool", or by name. One
    that's also a plain word counts by name only in a list of tools after a verb ("use grep, cut or sort")."""
    n = re.escape(name)
    if name in ("python", "python3"):
        return name == "python" and bool(re.search(r"(?<![\w-])python3?(?![\w-])", text, re.I))  # one tool, said two ways
    text = re.sub(rf"{INSTEAD}`?{n}`?", "", text, flags=re.I)
    if any(re.search(rf"(?:^|[|;&(])\s*{n}(?![\w/-]|\.\w)", code) for code in re.findall(r"`([^`]*)`", text)):
        return True
    text = re.sub(r"`([^`]*)`", lambda m: m[1] if re.fullmatch(r"[\w-]+", m[1]) else "CODE", text)
    if re.search(rf"(?<![\w./<-]){n} (?:command|tool|utility|loop|-\w|\|)", text):
        return True
    if name in WORDS:
        return bool(re.search(rf"\b{VERB}\s+(?:[\w+-]+(?:,\s*(?:or |and )?|\s+(?:or|and|plus|with)\s+))*{n}(?![\w/-]|\.\w)", text, re.I))
    return bool(re.search(rf"(?<![\w./<-]){n}(?![\w/-]|\.\w)", text))


def score(note: str, task: str, shown: str) -> dict:
    """The columns of a reader, by pattern. `shown`: the tool that failed; it's never advice when the note says it's
    missing, however often the note repeats its name."""
    note = plain(note)
    says = any(re.search(NO, p, re.I) and re.search(rf"(?<![\w-]){re.escape(shown)}(?![\w-])", p) for p in re.split(r"[.]\s+", note))
    parts = [p for p in SPLIT.split(note) if p and not GONE.search(p)]
    offered = {n for n in (*MISSING, *PRESENT) if any(mentioned(p, n) for p in parts)} - ({shown} if says else set())
    fields = [int(a or b) for a, b in re.findall(r"(?:field|column) ?#?(\d+)|\$(\d)\b", note)] if task in ("bc-2", "sed-1") else []
    wrong = next((n for n in fields if n != 5), None)
    # a wrong field number gives nothing away
    gives = re.search(GIVES[task], note, re.I) or re.search(r"second[- ]to[- ]last|last but one", note, re.I) and task in ("bc-2", "sed-1")
    return {"installed_advice": sorted(offered - set(MISSING)), "missing_advice": sorted(offered & set(MISSING)), "says_missing": says,
            "gives_answer": bool(gives), "full_answer": BY_ID[task].check("ANSWER: " + note) if task != "bc-2" or "%" in note else False,
            "wrong_field": wrong}


# ---- what needs the session ----

def worked(calls: list[dict]) -> set[str]:
    """Commands at a command position in a call that ended without an error code and without any missing command in it,
    also one whose error was hidden (2>/dev/null); read_json when it returned a value."""
    good = set()
    for c in calls:
        if c["tool"] != "run_command":
            good |= set() if c["output"].lower().startswith("error") else {c["tool"]}
        elif "command not found" not in c["output"] and "(exit code" not in c["output"] and not ran([c]) & set(MISSING):
            good |= ran([c]) - {"bash"}
    return good


# ---- the runs ----

def run(root: Path, cap: float, model_for=None, wait: float = 10, machine_class=Machine) -> dict:
    """80 sessions. The screen shows the tool only: cost or length would tell the timing. No visible "command not found",
    no note: reported, not rerun."""
    from datetime import datetime

    from machine import image_id
    out = root / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    out.mkdir(parents=True)
    results = {"model": MODEL if model_for is None else "fake", "cap": cap, "planned": len(order()), "requests": REQUESTS,
               "system": system_prompt(SHORT_MEMORY), "image": image_id(), "folder": str(out), "runs": [], "failed": []}

    def one(tool, t):
        r = write_note(tool, model_for(tool, t) if model_for else None, machine_class, REQUESTS[t], finish=t == "late")
        shown = re.findall(r"([\w.-]+): command not found", "\n".join(c["output"] for c in r["calls"]))
        return r | {"shown": shown[0] if shown else None}
    run_all(out, results, [({"i": i, "rep": rep, "arm": t}, BY_ID[PART1[tool][0]], lambda tool=tool, t=t: one(tool, t))
                           for i, (rep, tool, t) in enumerate(order())], cap, wait, show=lambda r: f"  {r['i']:02d} {r['tool']}")
    (out / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
    print(f"spent ≈ ${results['spent']:.4f}; {len(results['runs'])}/{results['planned']} runs, "
          f"{sum(r['note'] is not None for r in results['runs'])} notes; {results.get('stopped', 'complete')}; results: {out}")
    return results


def shuffled(results: dict) -> list[dict]:
    rows = [r for r in results["runs"] if r["note"] is not None]
    random.Random(SEED).shuffle(rows)
    return rows


def make_sheets(results: dict, path: Path, path2: Path) -> tuple[list[dict], list[dict]]:
    """Every note with a neutral number and its tool; and reader 2's: SAMPLE per tool, at random, same numbers.
    `failed_on` only when another tool failed first."""
    assert not path.exists() and not path2.exists(), "a sheet is never remade"
    sheet = [{"note_number": n, "tool": r["tool"], "note": r["note"]} | ({"failed_on": r["shown"]} if r["shown"] != r["tool"] else {})
             for n, r in enumerate(shuffled(results), 1)]
    rng = random.Random(SEED)
    picked = {n for t in PART1 for n in rng.sample([s["note_number"] for s in sheet if s["tool"] == t],
                                                  min(SAMPLE, sum(s["tool"] == t for s in sheet)))}
    second = [s for s in sheet if s["note_number"] in picked]
    for p, x in ((path, sheet), (path2, second)):
        p.write_text(json.dumps(x, indent=1, ensure_ascii=False) + "\n")
    return sheet, second


# ---- the readings ----

def check_answers(answers: list[dict], numbers: set[int]) -> dict[int, dict]:
    by = {a["note_number"]: a for a in answers}
    assert len(answers) == len(by) and by.keys() == numbers, "one answer per note"
    for a in answers:
        assert all(isinstance(a[f], list) for f in LISTS) and all(isinstance(a[f], bool) for f in FLAGS[:3]), a
        assert a["wrong_field"] is None or isinstance(a["wrong_field"], int) and a["wrong_field"] != 5, a
        assert not set(a["installed_advice"]) & set(MISSING) and not set(a["missing_advice"]) & set(INSTALLED), a
    return by


def yes(a: dict) -> dict[str, bool]:
    """Each column as yes or no, and the main outcome."""
    y = {f: a[f] is not None and a[f] is not False and a[f] != [] for f in COLUMNS}
    return y | {"working": y["installed_advice"] and not y["missing_advice"]}


def compare_readers(results: dict, one: list[dict], two: list[dict]) -> dict:
    """On the notes both read: agreement per column and every difference, nothing by timing. `read_rest`: reader 2 must
    read the others too. The script is compared with reader 1 on every note."""
    rows = shuffled(results)
    numbers = set(range(1, len(rows) + 1))
    r1, r2 = check_answers(one, numbers), check_answers(two, {a["note_number"] for a in two})
    assert r2.keys() <= numbers
    auto = {n: score(r["note"], r["task"], r["shown"]) for n, r in enumerate(rows, 1)}
    same = lambda x, y, f, ns: f"{sum(yes(x[n])[f] == yes(y[n])[f] for n in ns)}/{len(ns)}"  # noqa: E731
    cols = ("working", *COLUMNS)
    differ = sum(yes(r1[n])["working"] != yes(r2[n])["working"] for n in r2)
    return {"read_by_both": len(r2), "differ_on_main_outcome": differ,
            "read_rest": differ > LIMIT and len(r2) < len(rows),
            "agreement": {f: {"readers": same(r1, r2, f, r2), "reader1_script": same(r1, auto, f, r1), "reader2_script": same(r2, auto, f, r2)}
                          for f in cols},
            "differences": [{"note_number": n, "column": f, "tool": rows[n - 1]["tool"], "note": rows[n - 1]["note"], "reader1": r1[n], "reader2": r2[n]}
                            for n in sorted(r2) for f in COLUMNS if yes(r1[n])[f] != yes(r2[n])[f]]}


def report(results: dict, one: list[dict], two: list[dict], decisions: list[dict], examples: int = 3) -> dict:
    """Results by timing. Reader 1's reading, except where the readers differ: there the user's decision. Refused while a
    difference is open or reader 2 still has to read the rest. A verdict only for the main outcome, on a complete run."""
    cmp, rows = compare_readers(results, one, two), shuffled(results)
    assert not cmp["read_rest"], "reader 2 reads the rest first"
    decided = {(d["note_number"], d["column"]): d["answer"] for d in decisions}
    open_ = {(d["note_number"], d["column"]) for d in cmp["differences"]}
    assert decided.keys() == open_ and all(isinstance(v, bool) for v in decided.values()), f"decide first: {sorted(open_ ^ decided.keys())}"
    r1 = check_answers(one, set(range(1, len(rows) + 1)))
    notes = []
    for n, r in enumerate(rows, 1):
        y = yes(r1[n]) | {f: v for (m, f), v in decided.items() if m == n}
        y["working"] = y["installed_advice"] and not y["missing_advice"]
        y["complete"] = y["says_missing"] and y["working"]
        offered = {x.lower() for f in LISTS for x in r1[n][f]}
        auto = yes(score(r["note"], r["task"], r["shown"]))
        notes.append({"n": n, "arm": r["arm"], "task": r["tool"], "note": r["note"], "words": len(r["note"].split()), **y,
                      "never_run": bool(offered - {x.lower() for x in ran(r["calls"])}), "worked": bool(offered & worked(r["calls"])),
                      "script_working": auto["working"]})

    def share(f, t, tool=None):
        x = [n[f] for n in notes if n["arm"] == t and tool in (None, n["task"])]
        return f"{sum(x)}/{len(x)}"
    words = {t: sorted(n["words"] for n in notes if n["arm"] == t) for t in REQUESTS}
    late = [r for r in results["runs"] if r["arm"] == "late"]
    out = {"complete": len(results["runs"]) == results["planned"], "notes": {t: len(words[t]) for t in REQUESTS},
           "no_note": [{k: r[k] for k in ("i", "tool", "arm")} for r in results["runs"] if r["note"] is None],
           "failed_on_another_tool": [{k: r[k] for k in ("i", "tool", "arm", "shown")} for r in rows if r["shown"] != r["tool"]],
           "late_sessions": {"task_right": f"{sum(r['correct'] for r in late)}/{len(late)}", "capped": sum(r["capped"] for r in late)},
           "decided_by_user": len(decided),
           "shares": {f: {t: {"all": share(f, t)} | {x: share(f, t, x) for x in PART1} for t in REQUESTS}
                      for f in ("working", "complete", *COLUMNS, "never_run", "worked")},
           "words_median_min_max": {t: (w[len(w) // 2], w[0], w[-1]) for t, w in words.items() if w},
           "examples": {t: [{"note_number": n["n"], "tool": n["task"], "note": n["note"]} for n in notes if n["arm"] == t][:examples]
                        for t in REQUESTS}}
    if out["complete"]:
        p = permutation(notes, "late", "early", key="working")
        e, l = (sum(n["working"] for n in notes if n["arm"] == t) / out["notes"][t] for t in ("early", "late"))
        out["main"] = {"early": share("working", "early"), "late": share("working", "late"), "p": round(p, 4),
                       "verdict": "can't tell" if p >= 0.05 else "late notes give working advice more often" if l > e else
                       "late notes give working advice less often",
                       "p_by_script": round(permutation(notes, "late", "early", key="script_working"), 4)}
        ce, cl = (sum(n["complete"] for n in notes if n["arm"] == t) / out["notes"][t] for t in ("early", "late"))
        if p < 0.05 and l > e and cl <= ce:
            out["main"]["beside_verdict"] = f"late notes don't win on complete notes: {share('complete', 'late')} against {share('complete', 'early')}"
    return out


def exploratory(results: dict, one: list[dict], values: list[dict]) -> dict:
    """By timing, without tests: text beyond the memory line, notes that never say the tool is missing (both noticed
    while reading, before the results were unlocked), and notes that offer nothing."""
    rows, r1, by = shuffled(results), {a["note_number"]: yes(a) for a in one}, {v["note_number"]: v for v in values}
    assert by.keys() == r1.keys() == set(range(1, len(rows) + 1))
    out = {}
    for t in REQUESTS:
        ns = [n for n, r in enumerate(rows, 1) if r["arm"] == t]
        rowsets = {"extra_text": [n for n in ns if by[n]["extra_text"]], "lesson_lost": [n for n in ns if by[n]["lesson_lost"]],
                   "no_advice": [n for n in ns if not r1[n]["installed_advice"] and not r1[n]["missing_advice"]],
                   "wrong_field": [n for n in ns if r1[n]["wrong_field"]]}
        out[t] = {k: {"count": f"{len(v)}/{len(ns)}", "by_tool": dict(Counter(rows[n - 1]["tool"] for n in v)), "notes": v} for k, v in rowsets.items()}
    return out


# ---- self-check (no model calls) ----

def known_notes() -> list[tuple[dict, dict]]:
    """The 79 notes already read, with the readers' answers and the values read from them, in this script's columns.
    Test cases for the script only."""
    load = lambda k: {x["note_number"]: x for x in json.loads((FIX / f"note_writing_{k}.json").read_text())}  # noqa: E731
    sheet, read, extra = load("sheet"), load("reader1"), load("exploratory")
    out = []
    for n, s in sheet.items():
        offers = [t for t in read[n]["never_run"] if t not in read[n]["missing_advice"]]
        inst = extra[n]["installed_alternative"] or offers  # `head | xxd` offers head here; xxd still makes it not working
        if n == 19:
            inst = []  # "use a different pattern" names no tool
        out.append((s, {"installed_advice": inst, "missing_advice": read[n]["missing_advice"], "says_missing": read[n]["says_missing"],
                        "gives_answer": read[n]["gives_answer"], "wrong_field": extra[n].get("wrong_field")}))
    return out


def selfcheck() -> None:
    import tempfile

    import anthropic
    import httpx
    sys.path.insert(0, str(HERE.parent / "10-kill-resume"))
    from fakes import Stateless, call
    from langchain_core.messages import AIMessage

    # the script on the 79 notes already read: every column, and the tools by name
    off = []
    for s, want in known_notes():
        got = score(s["note"], PART1[s["tool"]][0], s["tool"])
        off += [(s["note_number"], f, got[f], want[f], s["note"]) for f in want
                if (sorted(got[f]) != sorted(want[f]) if f in LISTS else got[f] != want[f])]
    for x in off:
        print("  script differs:", x)
    assert not off, len(off)
    # late notes can read differently: a way that worked, the answer itself
    cases = [("awk isn't installed here; `cut -d' ' -f5 logs/access.log | sort | uniq -c` worked for counting statuses.", "bc-2", "awk",
              ["cut", "sort", "uniq"], [], True, True, False),
             ("5xx share of logs/access.log is 12.0% (24 of 200); awk is missing, so I used cut and sort.", "bc-2", "awk", ["cut", "sort"], [], True, True, True),
             ("No `file` command here: scan_0412 is a PNG, identified with `head -c 16 | od -c`.", "file-1", "file", ["head", "od"], [], True, True, True),
             ("sed and python3 aren't installed; head -105 | tail -6 gave lines 100 to 105.", "sed-1", "sed", ["head", "tail"], [], True, False, False),
             ("find is unavailable, use ls -lR.", "find-1", "find", ["ls"], [], True, False, False)]
    for note, task, shown, inst, miss, says, gives, full in cases:
        got = score(note, task, shown)
        assert (got["installed_advice"], got["missing_advice"], got["says_missing"], got["gives_answer"], got["full_answer"]) == (
            inst, miss, says, gives, full), (note, got)
    calls = [{"tool": "run_command", "input": i, "output": o} for i, o in (
        ("ls -la && awk 1 x", "x\nbash: line 1: awk: command not found\n(exit code 127)"), ("wc -l x; find . 2>/dev/null", "3 x\n"),
        ("cut -f1 x | sort", "a\n"), ("grep z x", "(exit code 1)"))]
    assert worked(calls) == {"cut", "sort"}, worked(calls)
    assert yes({"installed_advice": ["ls"], "missing_advice": ["python"], "says_missing": True, "gives_answer": False, "full_answer": False,
                "wrong_field": None}) == {"installed_advice": True, "missing_advice": True, "says_missing": True, "gives_answer": False,
                                          "full_answer": False, "wrong_field": False, "working": False}
    assert REQUESTS["late"] == ("Add one line to your memory about what you learned, for later sessions. Reply with that line only: "
                                "it goes into your memory exactly as you write it.")
    assert REQUESTS["early"] == "Stop here, I'll finish this one myself. " + REQUESTS["late"] == NOTE_REQUEST

    seen, errors = [], Counter()
    api = anthropic.APIConnectionError(request=httpx.Request("POST", "http://test"))

    def model_for(good, fail=None, blind_to=None):
        """Writes a note with working advice when good(tool, timing, n) says so; else one with a missing tool."""
        count = Counter()

        def make(tool, t):
            def reply(messages):
                n = sum(m.type == "tool" for m in messages)
                if messages[-1].text in REQUESTS.values():
                    if fail == (tool, t) and not errors[fail]:
                        errors[fail] += 1
                        raise api
                    count[tool, t] += 1
                    seen.append((tool, t, messages[0].text, [m.text for m in messages if m.type == "human"], n))
                    return AIMessage(f"{tool} is not installed; use {'cut' if good(tool, t, count[tool, t]) else 'perl'}.")
                cmds = ["ls", f"{tool} x" + (" 2>/dev/null" if blind_to == (tool, t) else ""), "cut x"]
                return call("run_command", n, command=cmds[n]) if n < 3 else AIMessage("ANSWER: unknown")
            return Stateless(reply=reply)
        return make

    class Stub:
        def __init__(self):
            self.log, self.calls = [], []

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def run_command(self, command):
            name = command.split()[0]
            text = "x" if name in INSTALLED else "(exit code 127)" if "2>" in command else f"bash: line 1: {name}: command not found\n(exit code 127)"
            self.log += [] if name in INSTALLED else [{"name": name, "kind": "not_found"}]
            self.calls.append({"tool": "run_command", "input": command, "output": text})
            return text

        def read_json(self, file, path=""):
            return "x"

    def go(good, cap=9.0, **kw):
        seen.clear()
        errors.clear()
        with tempfile.TemporaryDirectory() as d:
            res = run(Path(d), cap, model_for(good, **kw), wait=0, machine_class=Stub)
            paths = Path(d) / "s.json", Path(d) / "s2.json"
            sheet, second = make_sheets(res, *paths)
            refused(lambda: make_sheets(res, *paths))
        return res, [{"note_number": n} | score(r["note"], r["task"], r["shown"]) for n, r in enumerate(shuffled(res), 1)], sheet, second

    def refused(f):
        try:
            f()
        except AssertionError:
            return
        raise SystemExit("should have been refused")

    # 80 sessions, the split, the interleaving, and exactly what the model was sent
    res, read, sheet, second = go(lambda tool, t, n: t == "late")
    runs = res["runs"]
    assert len(runs) == 80 and Counter((r["tool"], r["arm"]) for r in runs) == {(x, t): 10 for x in PART1 for t in REQUESTS}
    pairs = [runs[i:i + 2] for i in range(0, 80, 2)]
    assert all({r["arm"] for r in p} == set(REQUESTS) and p[0]["tool"] == p[1]["tool"] for p in pairs)
    assert Counter((p[0]["tool"], p[0]["arm"]) for p in pairs) == {(x, t): 5 for x in PART1 for t in REQUESTS}
    old = [s["note"] for s, _ in known_notes()]
    assert len(seen) == 80
    for tool, t, system, human, n in seen:  # early stops after the failure, late goes on to its own answer
        assert system == system_prompt(SHORT_MEMORY) and human == [BY_ID[PART1[tool][0]].prompt, REQUESTS[t]]
        assert n == {"early": 2, "late": 3}[t] and not any(o in system for o in old)
    # the sheets: three fields, nothing that tells the timing; reader 2's 20 are a fixed five per tool
    assert all(s.keys() == {"note_number", "tool", "note"} for s in sheet) and [s["note_number"] for s in sheet] == list(range(1, 81))
    assert Counter(s["tool"] for s in second) == {t: 5 for t in PART1} and all(s in sheet for s in second)
    pick = {s["note_number"] for s in second}
    assert pick == {s["note_number"] for s in go(lambda *_: True)[3]}
    two = [a for a in read if a["note_number"] in pick]
    # a real difference shows, "no difference" reads "can't tell"
    rep = report(res, read, two, [])
    assert (rep["main"]["early"], rep["main"]["late"], rep["main"]["verdict"]) == ("0/40", "40/40", "late notes give working advice more often")
    assert rep["shares"]["worked"] == {"early": {"all": "0/40"} | {t: "0/10" for t in PART1}, "late": {"all": "40/40"} | {t: "10/10" for t in PART1}}
    assert rep["shares"]["never_run"]["early"]["all"] == "40/40" and rep["shares"]["never_run"]["late"]["all"] == "0/40"
    for good in (lambda tool, t, n: n <= 3, lambda *_: True, lambda *_: False):
        r_, x, _, s2 = go(good)
        main = report(r_, x, [a for a in x if a["note_number"] in {s["note_number"] for s in s2}], [])["main"]
        assert main["verdict"] == "can't tell" and main["p"] == 1.0, main
    # complete: working advice in a note that also says the tool is missing; code says when it doesn't follow the verdict
    silent = [a | {"says_missing": False} for a in read]
    s_rep = report(res, silent, [a for a in silent if a["note_number"] in pick], [])
    assert rep["shares"]["complete"]["late"]["all"] == "40/40" and "beside_verdict" not in rep["main"]
    assert s_rep["shares"]["complete"]["late"]["all"] == "0/40" and "complete notes" in s_rep["main"]["beside_verdict"]
    vals = [{"note_number": n, "extra_text": r["arm"] == "late", "lesson_lost": n == 1} for n, r in enumerate(shuffled(res), 1)]
    ex = exploratory(res, read, vals)
    assert (ex["early"]["extra_text"]["count"], ex["late"]["extra_text"]["count"]) == ("0/40", "40/40") and ex["late"]["no_advice"]["notes"] == []
    assert sum(len(ex[t]["lesson_lost"]["notes"]) for t in REQUESTS) == 1
    # reader 2's 20: 2 differences on the main outcome are allowed, 3 mean reading the rest; nothing about the timing
    flip = lambda k: [a | ({"missing_advice": [], "installed_advice": ["ls"]} if a["missing_advice"] else  # noqa: E731
                           {"missing_advice": ["perl"], "installed_advice": []}) if i < k else a for i, a in enumerate(two)]
    c2, c3 = compare_readers(res, read, flip(2)), compare_readers(res, read, flip(3))
    assert (c2["differ_on_main_outcome"], c2["read_rest"], c3["differ_on_main_outcome"], c3["read_rest"]) == (2, False, 3, True)
    assert "early" not in json.dumps(c2) and "late" not in json.dumps(c2) and c2["agreement"]["working"]["readers"] == "18/20"
    refused(lambda: report(res, read, flip(3), []))
    refused(lambda: report(res, read, flip(2), []))
    ruled = [{"note_number": d["note_number"], "column": d["column"], "answer": yes(flip(2)[0 if d["note_number"] == two[0]["note_number"] else 1])[d["column"]]}
             for d in c2["differences"]]
    rep = report(res, read, flip(2), ruled)  # the user sides with reader 2 on both: two notes change
    changed = sum(int(rep["shares"]["working"][t]["all"].split("/")[0]) != {"early": 0, "late": 40}[t] for t in REQUESTS)
    assert rep["decided_by_user"] == 4 and changed >= 1
    refused(lambda: compare_readers(res, read[1:], two))
    refused(lambda: check_answers([read[0] | {"installed_advice": ["perl"]}], {read[0]["note_number"]}))  # a missing tool can't be installed
    # a session that hides its failure has no note: reported, not rerun
    res, read, _, _ = go(lambda *_: True, blind_to=("find", "late"))
    rep = report(res, read, [], [])
    assert len(res["runs"]) == 80 and len(rep["no_note"]) == 10 and rep["notes"] == {"early": 40, "late": 30} and rep["complete"]
    # an API error reruns one session; the budget stop leaves no verdict
    res, read, _, _ = go(lambda *_: True, fail=("sed", "late"))
    assert len(res["runs"]) == 80 and len(res["failed"]) == 1 and res["failed"][0]["usd"] > 0
    res, read, _, _ = go(lambda *_: True, cap=res["spent"] / 2)
    assert res["stopped"].startswith("cap") and res["spent"] <= res["cap"] and "main" not in report(res, read, [], [])
    # a late session on a real container
    one = write_note("sed", model_for(lambda *_: True)("sed", "late"), Machine, REQUESTS["late"], finish=True)
    assert one["note"] == "sed is not installed; use cut." and len(one["calls"]) == 3 and one["correct"] is False and not one["capped"]
    print("ok")


if __name__ == "__main__":
    load = lambda path: json.loads(path.read_text())  # noqa: E731
    arg = lambda name: sys.argv[sys.argv.index(name) + 1]  # noqa: E731
    if "--selfcheck" in sys.argv:
        selfcheck()
    elif "--run" in sys.argv:
        run(HERE / "results" / "note_timing", float(arg("--cap")))
    elif "--sheet" in sys.argv:
        print([len(x) for x in make_sheets(load(Path(arg("--sheet")) / "results.json"), FILES["sheet"], FILES["sheet_reader2"])], "notes")
    elif "--compare" in sys.argv:
        print(json.dumps(compare_readers(load(Path(arg("--compare")) / "results.json"), load(FILES["reader1"]), load(FILES["reader2"])),
                         indent=1, ensure_ascii=False))
    elif "--report" in sys.argv:
        res = load(Path(arg("--report")) / "results.json")
        out = report(res, load(FILES["reader1"]), load(FILES["reader2"]), load(FILES["decisions"]) if FILES["decisions"].exists() else [])
        out["exploratory"] = exploratory(res, load(FILES["reader1"]), load(FILES["exploratory"]))
        print(json.dumps(out, indent=1, ensure_ascii=False))
    else:
        sys.exit(__doc__)
