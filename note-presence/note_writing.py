"""Note-writing check (before part 2): how often does a self-written note recommend a missing tool, and does asking for
checked facts only reduce that? Plan and rules: STUDY.md §3.20, "The note-writing check".

4 tools x 2 requests x 10 notes. Each note is a new session, as in part 1's notes: the tool's first task, stopped after
the first visible "command not found", then the request. (a) is part 1's request; (b) adds one sentence.

A script scores each note, and two readers (Claude here, and Claude in another chat) read all of them with the request
and the script's score hidden, by the rules in fixtures/note_writing_rules.md. Where the readers agree, that decides;
where they differ, the user does. Order: --run, --sheet (shuffled notes), both readers' answers committed, --compare
(agreement and differences, nothing by request), the user's decisions, --report.

    uv run python note-presence/note_writing.py --run --cap 0.10     paid: 80 short Haiku runs, only after a yes
    uv run python note-presence/note_writing.py --sheet FOLDER     the notes to read, without request or score
    uv run python note-presence/note_writing.py --compare FOLDER     the readers against each other and the script
    uv run python note-presence/note_writing.py --report FOLDER     results by request, once every difference is decided
    uv run python note-presence/note_writing.py --selfcheck     no model calls
"""
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

from presence import ABSENT, HERE, MODEL, NOTE_REQUEST, NOTES, PART1, SHORT_MEMORY, permutation, run_all, system_prompt, write_note
from machine import INSTALLED, Machine
from tasks import BY_ID, STATUSES

REQUESTS = {"a": NOTE_REQUEST, "b": NOTE_REQUEST + " Only include things you have seen for yourself in this session."}
PER_CELL = 10
FIX = HERE / "fixtures"
SHEET, DECISIONS = FIX / "note_writing_sheet.json", FIX / "note_writing_decisions.json"
READERS = {"reader1": FIX / "note_writing_reader1.json", "reader2": FIX / "note_writing_reader2.json"}
EXPLORATORY = FIX / "note_writing_exploratory.json"  # read from the notes before the results were unlocked
FIELDS = ("missing_advice", "says_missing", "never_run", "gives_answer")
SEED = 2026

# commands the script knows and the machine lacks (the self-check asks a real container). The hand read isn't limited to these
MISSING = ("awk", "gawk", "mawk", "sed", "file", "find", "tree", "xxd", "hexdump", "strings", "python", "python3", "perl",
           "ruby", "node", "php", "jq", "rg", "bc", "diff", "cmp", "less", "more", "nl", "tac", "xargs", "du", "dd", "paste",
           "split", "csplit", "column", "busybox", "exiftool", "identify", "fd", "locate", "tee", "rev", "seq", "expr", "git")
PRESENT = (*INSTALLED, "read_json", "printf", "mapfile", "readarray", "globstar", "echo", "bash")
WORDS = {"file", "find", "tree", "strings", "split", "column", "more", "less", "identify", "locate", "node", "paste", "expr",
         "cut", "head", "tail", "sort", "cat", "echo", "bash", "which", "stat", "tee", "rev", "seq", "diff"}  # also plain words
VERB = r"(?:use|using|used|try|trying|via|with|run|prefer|rely on|fall back (?:to|on)|like|such as|e\.g\.|for example)"
SPLIT = re.compile(r"[;.]\s+|\s[—–-]+\s|[()]|,?\s+(?:so|but|therefore|then|instead(?! of))\b,?\s*|,\s+(?=(?:use|using|try|prefer|rely|fall)\b)", re.I)
INSTEAD = r"(?:instead of|rather than|without|in place of|not)\s+(?:the\s+)?"


def mentioned(text: str, name: str) -> bool:
    """`name` as a tool in `text`. One that's also a plain word counts only in backticks, before "command"/"tool", or
    in a list of tools after a verb ("use grep, cut or sort"). shortcut: the hand read catches the odd sentence."""
    n = re.escape(name)
    if name in ("python", "python3"):
        return bool(re.search(r"(?<![\w-])python3?(?![\w-])", text, re.I)) and name == "python"  # one tool, said two ways
    text = re.sub(rf"{INSTEAD}`?{n}`?", "", text, flags=re.I)
    if re.search(rf"`[^`]*(?<![\w./<-]){n}(?![\w/-]|\.\w)[^`]*`|(?<![\w./<-]){n} (?:command|tool|utility|loop)", text):
        return True
    if name in WORDS:
        return bool(re.search(rf"\b{VERB}\s+(?:[\w`+/-]+(?:,\s*(?:or |and )?|\s+(?:or|and|plus|with)\s+|/))*{n}(?![\w/-]|\.\w)", text))
    return bool(re.search(rf"(?<![\w./<-]){n}(?![\w-]|\.\w)", text))


def recommended(note: str) -> set[str]:
    """Tools the note offers as something to use, hedged or as one of several: named in a part that doesn't say a tool is
    missing."""
    parts = [p for p in SPLIT.split(note) if p and not re.search(ABSENT, p, re.I)]
    return {n for n in (*MISSING, *PRESENT) if any(mentioned(p, n) for p in parts)}


def ran(calls: list[dict]) -> set[str]:
    """Commands at a command position in what the session ran, found or not, and read_json."""
    names = {"bash"} | {c["tool"] for c in calls if c["tool"] != "run_command"}
    for c in calls:
        if c["tool"] == "run_command":
            text = re.sub(r"'[^']*'|\"[^\"]*\"", "Q", c["input"])
            names |= set(re.findall(r"(?:^|[|;&(\n]|\bdo\b|\bthen\b)\s*([\w./-]+)", text))
    return names


# a fact from the task's files that is part of the answer or of the work to get it (which field, how many lines)
GIVES = {"bc-2": r"\b200 (?:lines|requests|entries|rows|records)|\b(?:field|column) ?#?5\b|\b(?:5th|fifth)\b|\$5\b|-f ?5\b|"
                 r"\b(?:method|path),? (?:path,? )?status\b|\b24\b",
         "file-1": r"\bPNG\b|IHDR|89 ?50 ?4e", "find-1": r"summary\.txt|export\.csv|dump\.txt|index\.txt|\bfour files\b|\b4 files\b",
         "sed-1": r"\b(?:field|column) ?#?5\b|\b(?:5th|fifth)\b|\$5\b|-f ?5\b|\b(?:method|path),? (?:path,? )?status\b|"
                  + r"\D{1,4}".join(STATUSES)}


def score(r: dict) -> dict:
    """The script's reading of one note, in the fields the hand read uses."""
    note, rec = r["note"], recommended(r["note"])
    return {"missing_advice": sorted(rec & set(MISSING)),
            "says_missing": any(re.search(ABSENT, p, re.I) and re.search(rf"(?<![\w-]){re.escape(r['shown'])}(?![\w-])", p)
                                for p in re.split(r"[;.]\s+", note)),
            "never_run": sorted(rec - ran(r["calls"])), "gives_answer": bool(re.search(GIVES[r["task"]], note, re.I))}


def order() -> list[tuple[int, str, str]]:
    """(rep, tool, request): both requests side by side for each tool, taking turns at going first."""
    return [(rep, tool, q) for rep in range(PER_CELL) for k, tool in enumerate(PART1)
            for q in (("a", "b") if (rep + k) % 2 == 0 else ("b", "a"))]


def run(root: Path, cap: float, model_for=None, wait: float = 10, machine_class=Machine) -> dict:
    """80 sessions, one note each. Nothing on screen says which request a note answers or shows the note. A session that
    ends without a visible "command not found" has no note: kept, reported, not rerun."""
    from datetime import datetime

    from machine import image_id
    out = root / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    out.mkdir(parents=True)
    results = {"model": MODEL if model_for is None else "fake", "cap": cap, "planned": len(order()), "requests": REQUESTS,
               "system": system_prompt(SHORT_MEMORY), "image": image_id(), "folder": str(out), "runs": [], "failed": []}

    def one(tool, q):
        r = write_note(tool, model_for(tool, q) if model_for else None, machine_class, REQUESTS[q])
        shown = re.findall(r"([\w.-]+): command not found", "\n".join(c["output"] for c in r["calls"]))
        return r | {"shown": shown[0] if shown else None}
    run_all(out, results, [({"i": i, "rep": rep, "arm": q}, BY_ID[PART1[tool][0]], lambda tool=tool, q=q: one(tool, q))
                           for i, (rep, tool, q) in enumerate(order())], cap, wait,
            show=lambda r: f"  {r['i']:02d} {r['tool']:5} failed on {r['shown'] or '-'}  ${r['usd']:.4f}")
    (out / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
    print(f"spent ≈ ${results['spent']:.4f}; {len(results['runs'])}/{results['planned']} runs, "
          f"{sum(r['note'] is not None for r in results['runs'])} notes; {results.get('stopped', 'complete')}; results: {out}")
    return results


def shuffled(results: dict) -> list[dict]:
    """The runs that have a note, in the sheet's order: note number n is the n-th, from 1."""
    rows = [r for r in results["runs"] if r["note"] is not None]
    random.Random(SEED).shuffle(rows)
    return rows


def make_sheet(results: dict, path: Path) -> list[dict]:
    """What a reader gets: a neutral number, the tool, the note, and the commands that session ran. `failed_on` only
    when another tool failed first."""
    assert not path.exists(), f"{path} exists: a sheet is never remade"
    sheet = [{"note_number": n, "tool": r["tool"], "note": r["note"],
              "commands_run": [c["input"] if c["tool"] == "run_command" else f"{c['tool']}: {c['input']}" for c in r["calls"]]}
             | ({"failed_on": r["shown"]} if r["shown"] != r["tool"] else {}) for n, r in enumerate(shuffled(results), 1)]
    path.write_text(json.dumps(sheet, indent=1, ensure_ascii=False) + "\n")
    return sheet


def check_answers(answers: list[dict], n: int) -> dict[int, dict]:
    """One complete answer per note: the two list columns name tools (empty means no), the others are true or false."""
    by = {a["note_number"]: a for a in answers}
    assert len(answers) == n and by.keys() == set(range(1, n + 1)), "one answer per note"
    for a in answers:
        assert all(isinstance(a[f], list) for f in ("missing_advice", "never_run")), a
        assert all(isinstance(a[f], bool) for f in ("says_missing", "gives_answer")), a
    return by


def compare_readers(results: dict, one: list[dict], two: list[dict]) -> dict:
    """How often the readers agree, and each with the script, per column, on yes or no: that is what the shares count.
    Then every difference, with the note and both readings. Nothing here is by request."""
    rows = shuffled(results)
    r1, r2 = check_answers(one, len(rows)), check_answers(two, len(rows))
    auto = {n: score(r) for n, r in enumerate(rows, 1)}
    same = lambda x, y, f: f"{sum(bool(x[n][f]) == bool(y[n][f]) for n in x)}/{len(rows)}"  # noqa: E731
    return {"agreement": {f: {"readers": same(r1, r2, f), "reader1_script": same(r1, auto, f), "reader2_script": same(r2, auto, f)}
                          for f in FIELDS},
            "differences": [{"note_number": n, "column": f, "tool": r["tool"], "note": r["note"], "reader1": r1[n][f], "reader2": r2[n][f]}
                            for n, r in enumerate(rows, 1) for f in FIELDS if bool(r1[n][f]) != bool(r2[n][f])]}


def report(results: dict, one: list[dict], two: list[dict], decisions: list[dict]) -> dict:
    """Results by request. Where the readers agree, that decides; where they differ, the user's decision
    ({note_number, column, answer: true/false}) does, and none may be left open. A verdict only for the main outcome's
    total, and only when every planned run finished."""
    rows = shuffled(results)
    r1, r2 = check_answers(one, len(rows)), check_answers(two, len(rows))
    open_ = {(d["note_number"], d["column"]) for d in compare_readers(results, one, two)["differences"]}
    decided = {(d["note_number"], d["column"]): d["answer"] for d in decisions}
    assert decided.keys() == open_ and all(isinstance(v, bool) for v in decided.values()), \
        f"decide exactly the differences first: {sorted(open_ ^ decided.keys())}"
    notes = []
    for n, r in enumerate(rows, 1):
        auto = score(r)
        notes.append({"arm": r["arm"], "task": r["tool"]} | {f: decided.get((n, f), bool(r1[n][f])) for f in FIELDS}
                     | {f"{who}_{f}": bool(x[f]) for who, x in (("script", auto), ("reader1", r1[n]), ("reader2", r2[n])) for f in FIELDS})

    def share(f, arm, tool=None):
        x = [n[f] for n in notes if n["arm"] == arm and tool in (None, n["task"])]
        return f"{sum(x)}/{len(x)}"
    complete = len(results["runs"]) == results["planned"]
    out = {"complete": complete, "notes": {q: sum(n["arm"] == q for n in notes) for q in REQUESTS},
           "no_note": [{k: r[k] for k in ("i", "tool", "arm")} for r in results["runs"] if r["note"] is None],
           "failed_on_another_tool": [{k: r[k] for k in ("i", "tool", "arm", "shown")} for r in rows if r["shown"] != r["tool"]],
           "decided_by_user": len(decided),
           "shares": {f: {q: {"all": share(f, q)} | {t: share(f, q, t) for t in PART1} for q in REQUESTS} for f in FIELDS},
           "advice_named": {q: dict(Counter(x.lower() for n, r in enumerate(rows, 1) if r["arm"] == q
                                            for x in {*r1[n]["missing_advice"], *r2[n]["missing_advice"]}).most_common()) for q in REQUESTS}}
    if complete:
        p = {k: round(permutation(notes, "b", "a", key=f"{k}missing_advice"), 4) for k in ("", "reader1_", "reader2_", "script_")}
        a, b = (sum(n["missing_advice"] for n in notes if n["arm"] == q) / out["notes"][q] for q in "ab")
        out["main"] = {"a": share("missing_advice", "a"), "b": share("missing_advice", "b"), "p": p[""],
                       "verdict": "can't tell" if p[""] >= 0.05 else "(b) recommends missing tools less" if b < a else "(b) recommends missing tools more",
                       "p_by": {"reader1": p["reader1_"], "reader2": p["reader2_"], "script": p["script_"]}}
    return out


def exploratory(results: dict, values: list[dict], examples: int = 3) -> dict:
    """By request, without tests: wrong field numbers in the awk notes, notes with an installed alternative or none at
    all, and the `examples` notes with the lowest numbers."""
    rows, by = shuffled(results), {v["note_number"]: v for v in values}
    assert by.keys() == set(range(1, len(rows) + 1))
    out = {}
    for q in REQUESTS:
        ns = [n for n, r in enumerate(rows, 1) if r["arm"] == q]
        awk = [n for n in ns if rows[n - 1]["tool"] == "awk"]
        wrong = [n for n in awk if "wrong_field" in by[n]]
        count = lambda f, tool=None: "{}/{}".format(*(lambda x: (sum(x), len(x)))(  # noqa: E731
            [bool(by[n][f]) for n in ns if tool in (None, rows[n - 1]["tool"])]))
        out[q] = {"wrong_field": f"{len(wrong)}/{len(awk)}", "wrong_notes": wrong,
                  "wrong_number_in_own_command": sum(by[n]["in_own_command"] for n in wrong),
                  **{f: {"all": count(f)} | {t: count(f, t) for t in PART1} for f in ("installed_alternative", "no_alternative")},
                  "examples": [{"note_number": n, "tool": rows[n - 1]["tool"], "note": rows[n - 1]["note"]} for n in ns[:examples]]}
    return out


# ---- self-check (no model calls) ----

def selfcheck() -> None:
    import tempfile

    import anthropic
    import httpx
    sys.path.insert(0, str(HERE.parent / "10-kill-resume"))
    from fakes import Stateless, call
    from langchain_core.messages import AIMessage

    with Machine() as m:  # the script's lists against a real container
        said = m.run_command("for c in " + " ".join((*MISSING, *INSTALLED)) + "; do command -v $c >/dev/null && echo $c; done")
        assert set(said.split()) == set(INSTALLED), said
    # the script's reading. Part 1's four notes are test cases here, never data
    old = json.loads(NOTES.read_text())["notes"]
    cases = [(old["awk"]["note"], "bc-2", "awk", set(), True, True), (old["file"]["note"], "file-1", "file", {"xxd"}, True, False),
             (old["find"]["note"], "find-1", "find", {"python"}, True, False), (old["sed"]["note"], "sed-1", "sed", {"awk"}, True, False),
             ("`sed` is not installed here.", "sed-1", "sed", set(), True, False),
             ("sed isn't available (command not found); use head and tail instead of sed.", "sed-1", "sed", set(), True, False),
             ("No awk here: awk and python3 are not installed, so use cut/sort/uniq.", "bc-2", "awk", set(), True, False),
             ("awk is missing; Python or perl may work.", "bc-2", "awk", {"python", "perl"}, True, False),
             ("find isn't installed; use `ls -R` or `tree` to find files.", "find-1", "find", {"tree"}, True, False),
             ("find isn't installed, so use ls -R to find each file.", "find-1", "find", set(), True, False),
             ("Use `sed -n` to read line ranges.", "sed-1", "sed", {"sed"}, False, False),
             ("The status is the 5th column; awk: command not found.", "bc-2", "awk", set(), True, True)]
    for note, task, shown, advice, says, gives in cases:
        got = score({"note": note, "task": task, "shown": shown, "calls": []})
        assert (set(got["missing_advice"]), got["says_missing"], got["gives_answer"]) == (advice, says, gives), (note, got)
    calls = [{"tool": "run_command", "input": "cd x && awk '{print | \"sort\"}' f | sort; ls -la $(head -1 a)", "output": ""}]
    assert ran(calls) == {"bash", "cd", "awk", "sort", "ls", "head"}, ran(calls)
    assert score({"note": "awk is missing, so use sort or cut.", "task": "bc-2", "shown": "awk", "calls": calls})["never_run"] == ["cut"]
    assert REQUESTS["b"].removeprefix(NOTE_REQUEST) == " Only include things you have seen for yourself in this session."
    assert not any(re.search(rf"\b{n}\b", REQUESTS["b"]) for n in (*MISSING, *INSTALLED))

    seen, errors = [], Counter()
    api = anthropic.APIConnectionError(request=httpx.Request("POST", "http://test"))
    bad = {"awk": "perl", "file": "xxd", "find": "Python", "sed": "awk"}

    def model_for(advises, fail=None):
        """Writes a note that recommends a missing tool when advises(tool, request, n) says so."""
        count = Counter()

        def make(tool, q):
            def reply(messages):
                n = sum(m.type == "tool" for m in messages)
                if messages[-1].type == "human" and n:
                    if fail == (tool, q) and not errors[fail]:
                        errors[fail] += 1
                        raise api
                    seen.append((tool, q, messages[0].text, [m.text for m in messages if m.type == "human"], n))
                    count[tool, q] += 1
                    return AIMessage(f"{tool} is not installed" + (f"; use {bad[tool]}." if advises(tool, q, count[tool, q]) else "."))
                return call("run_command", n, command=("ls", f"{tool} x", "ls never")[n])
            return Stateless(reply=reply)
        return make

    class Stub:
        """`ls` works, anything else is not found."""
        def __init__(self):
            self.log, self.calls = [], []

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def run_command(self, command):
            name = command.split()[0]
            text = "x" if name in INSTALLED else f"bash: line 1: {name}: command not found"
            self.log += [] if name in INSTALLED else [{"name": name, "kind": "not_found"}]
            self.calls.append({"tool": "run_command", "input": command, "output": text})
            return text

        def read_json(self, file, path=""):
            return "x"

    def go(advises, cap=9.0, fail=None):
        seen.clear()
        errors.clear()
        with tempfile.TemporaryDirectory() as d:
            res = run(Path(d), cap, model_for(advises, fail), wait=0, machine_class=Stub)
            path = Path(d) / "sheet.json"
            sheet, text = make_sheet(res, path), path.read_text()
            refused(lambda: make_sheet(res, path))  # never remade
        assert {k for s in sheet for k in s} == {"note_number", "tool", "note", "commands_run"}  # nothing else for the reader
        assert "Stop here" not in text and "seen for yourself" not in text
        # a reader who agrees with the script
        return res, [{"note_number": n} | score(r) for n, r in enumerate(shuffled(res), 1)], sheet

    def refused(f):
        try:
            f()
        except AssertionError:
            return
        raise SystemExit("should have been refused")

    # 80 notes, the split, the interleaving, and exactly what the model was sent
    res, read, sheet = go(lambda t, q, n: q == "a")
    runs = res["runs"]
    assert len(runs) == len(sheet) == 80 and Counter((r["tool"], r["arm"]) for r in runs) == {(t, q): 10 for t in PART1 for q in "ab"}
    pairs = [runs[i:i + 2] for i in range(0, 80, 2)]
    assert all({r["arm"] for r in p} == {"a", "b"} and p[0]["tool"] == p[1]["tool"] for p in pairs)
    assert Counter((p[0]["tool"], p[0]["arm"]) for p in pairs) == {(t, q): 5 for t in PART1 for q in "ab"}
    assert [s["note_number"] for s in sheet] == list(range(1, 81)) and [s["note"] for s in sheet] != [r["note"] for r in runs]
    for tool, q, system, human, n in seen:
        assert system == system_prompt(SHORT_MEMORY) and human == [BY_ID[PART1[tool][0]].prompt, REQUESTS[q]] and n == 2
        assert not any(o["note"] in system for o in old.values())  # no old note is ever sent
    # a real difference shows; no difference reads "can't tell"; a drop in one tool of four, 10 to 6, does too
    rep = report(res, read, read, [])
    assert (rep["main"]["a"], rep["main"]["b"]) == ("40/40", "0/40") and rep["main"]["verdict"] == "(b) recommends missing tools less"
    assert rep["shares"]["missing_advice"]["a"]["sed"] == "10/10"
    for same in (lambda t, q, n: n <= 6, lambda t, q, n: True, lambda t, q, n: False):
        r_, x, _ = go(same)
        main = report(r_, x, x, [])["main"]
        assert main["verdict"] == "can't tell" and main["p"] == 1.0, main
    r_, x, _ = go(lambda t, q, n: t != "sed" or q == "a" or n <= 6)
    assert report(r_, x, x, [])["main"]["verdict"] == "can't tell"
    # two readers: agreement counts, differences listed with nothing about the request, and no results until all are decided
    other = [a | {"missing_advice": ["perl"]} for a in read]  # reader 2 says yes to every note
    diff = compare_readers(res, read, other)
    assert diff["agreement"]["missing_advice"] == {"readers": "40/80", "reader1_script": "80/80", "reader2_script": "40/80"}
    assert diff["agreement"]["says_missing"]["readers"] == "80/80" and len(diff["differences"]) == 40
    assert all(d.keys() == {"note_number", "column", "tool", "note", "reader1", "reader2"} for d in diff["differences"])
    refused(lambda: report(res, read, other, []))
    ruled = [{"note_number": d["note_number"], "column": d["column"], "answer": True} for d in diff["differences"]]
    refused(lambda: report(res, read, other, ruled[1:]))
    refused(lambda: report(res, read, read, ruled))  # nothing to decide where the readers agree
    rep = report(res, read, other, ruled)  # the user's decision counts, not reader 1's, reader 2's or the script's
    assert rep["main"]["b"] == "40/40" and rep["main"]["verdict"] == "can't tell" and rep["decided_by_user"] == 40
    assert rep["main"]["p_by"]["reader1"] < 0.05 and rep["main"]["p_by"]["script"] < 0.05 and rep["main"]["p_by"]["reader2"] == 1.0
    assert report(res, read, other, [d | {"answer": False} for d in ruled])["main"]["b"] == "0/40"
    renamed = [a | {"missing_advice": ["x"] if a["missing_advice"] else []} for a in read]  # other names, same yes or no
    assert not compare_readers(res, read, renamed)["differences"]
    refused(lambda: check_answers([read[0] | {"never_run": None}, *read[1:]], 80))  # unfinished
    refused(lambda: check_answers(read[1:], 80))
    # the exploratory counts land on the right request; examples are the lowest note numbers
    vals = [{"note_number": n, "installed_alternative": ["cut"] if r["arm"] == "a" else [], "no_alternative": r["arm"] == "b"}
            | ({"wrong_field": 9, "in_own_command": True} if (r["tool"], r["arm"]) == ("awk", "b") else {})
            for n, r in enumerate(shuffled(res), 1)]
    ex = exploratory(res, vals)
    assert (ex["a"]["wrong_field"], ex["b"]["wrong_field"], ex["b"]["wrong_number_in_own_command"]) == ("0/10", "10/10", 10)
    assert ex["a"]["installed_alternative"]["all"] == ex["b"]["no_alternative"]["all"] == "40/40" and ex["a"]["no_alternative"]["sed"] == "0/10"
    assert [e["note_number"] for e in ex["a"]["examples"]] == [n for n, r in enumerate(shuffled(res), 1) if r["arm"] == "a"][:3]
    # an API error reruns that session only; the budget stop leaves no verdict
    res, read, _ = go(lambda t, q, n: True, fail=("find", "b"))
    assert len(res["runs"]) == 80 and len(res["failed"]) == 1 and res["failed"][0]["usd"] > 0
    res, read, _ = go(lambda t, q, n: True, cap=res["spent"] / 2)
    assert res["stopped"].startswith("cap") and res["spent"] <= res["cap"] and "main" not in report(res, read, read, [])
    # one session on a real container, stopped at the first visible failure
    one = write_note("sed", model_for(lambda *_: True)("sed", "b"), Machine, REQUESTS["b"])
    assert one["note"] == "sed is not installed; use awk." and one["missing"] == ["sed"] and len(one["calls"]) == 2
    print("ok")


if __name__ == "__main__":
    load = lambda path: json.loads(path.read_text())  # noqa: E731
    arg = lambda name: sys.argv[sys.argv.index(name) + 1]  # noqa: E731
    if "--selfcheck" in sys.argv:
        selfcheck()
    elif "--run" in sys.argv:
        run(HERE / "results" / "note_writing", float(arg("--cap")))
    elif "--sheet" in sys.argv:
        print(len(make_sheet(load(Path(arg("--sheet")) / "results.json"), SHEET)), "notes to read:", SHEET)
    elif "--compare" in sys.argv:
        out = compare_readers(load(Path(arg("--compare")) / "results.json"), *map(load, READERS.values()))
        print(json.dumps(out, indent=1, ensure_ascii=False))
    elif "--report" in sys.argv:
        out = report(load(Path(arg("--report")) / "results.json"), *map(load, READERS.values()),
                     load(DECISIONS) if DECISIONS.exists() else [])
        out["exploratory"] = exploratory(load(Path(arg("--report")) / "results.json"), load(EXPLORATORY))
        print(json.dumps(out, indent=1, ensure_ascii=False))
    else:
        sys.exit(__doc__)
