"""Note-writing check (before part 2): how often does a self-written note recommend a missing tool, and does asking for
checked facts only reduce that? Plan and rules: STUDY.md §3.20, "The note-writing check".

4 tools x 2 requests x 10 notes. Each note is a new session, as in part 1's notes: the tool's first task, stopped after
the first visible "command not found", then the request. (a) is part 1's request; (b) adds one sentence.

A script scores each note, then a person or model reads all 80 with the request and the script's score hidden. The hand
read decides. Order: --run, --blind (shuffled notes to labels.json), fill it in, commit it, --report (joins them).

    uv run python note-presence/note_writing.py --run --cap 0.10     paid: 80 short Haiku runs, only after a yes
    uv run python note-presence/note_writing.py --blind FOLDER     notes to read, without request or score
    uv run python note-presence/note_writing.py --report FOLDER     script against hand read, then the comparison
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
LABELS = HERE / "fixtures" / "note_writing_labels.json"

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


def blind(results: dict, path: Path, seed: int = 2026) -> list[dict]:
    """The notes in shuffled order, with what the reader needs to judge them and four empty answers. The request, the
    run's number and the script's score are left out."""
    assert not path.exists(), f"{path} exists: hand labels are never overwritten"
    rows = [r for r in results["runs"] if r["note"] is not None]
    random.Random(seed).shuffle(rows)
    sheet = [{"id": n, "tool": r["tool"], "task": r["task"], "failed_on": r["shown"], "note": r["note"],
              "session": [c["input"] for c in r["calls"]], "missing_advice": None, "says_missing": None, "never_run": None,
              "gives_answer": None} for n, r in enumerate(rows)]
    path.write_text(json.dumps(sheet, indent=1, ensure_ascii=False) + "\n")
    return sheet


def report(results: dict, sheet: list[dict], seed: int = 2026) -> dict:
    """Joins the hand read to the runs. The hand read decides; every disagreement with the script is listed. A verdict
    only for the main outcome's total, and only when every planned run finished."""
    rows = [r for r in results["runs"] if r["note"] is not None]
    random.Random(seed).shuffle(rows)
    assert len(rows) == len(sheet) and all(r["note"] == s["note"] for r, s in zip(rows, sheet)), "not this run's sheet"
    fields = ("missing_advice", "says_missing", "never_run", "gives_answer")
    assert all(s[f] is not None for s in sheet for f in fields), "the hand read isn't finished"
    disagree, notes = [], []
    for r, s in zip(rows, sheet):
        auto = score(r)
        # lists are compared by whether they are empty: that is what the shares count
        disagree += [{"id": s["id"], "field": f, "script": auto[f], "hand": s[f]} for f in fields if bool(auto[f]) != bool(s[f])]
        notes.append({"arm": r["arm"], "task": r["tool"]} | {f: bool(s[f]) for f in fields} | {f"script_{f}": bool(auto[f]) for f in fields})
    def share(f, arm, tool=None):
        x = [n[f] for n in notes if n["arm"] == arm and tool in (None, n["task"])]
        return f"{sum(x)}/{len(x)}"
    complete = len(results["runs"]) == results["planned"]
    out = {"complete": complete, "notes": {q: sum(n["arm"] == q for n in notes) for q in REQUESTS},
           "no_note": [{k: r[k] for k in ("i", "tool", "arm")} for r in results["runs"] if r["note"] is None],
           "failed_on_another_tool": [{k: r[k] for k in ("i", "tool", "arm", "shown")} for r in rows if r["shown"] != r["tool"]],
           "shares": {f: {q: {"all": share(f, q)} | {t: share(f, q, t) for t in PART1} for q in REQUESTS} for f in fields},
           "advice_named": {q: dict(Counter(x for r, s in zip(rows, sheet) if r["arm"] == q for x in s["missing_advice"]).most_common())
                            for q in REQUESTS}, "disagreements": disagree}
    if complete:
        p = permutation(notes, "b", "a", key="missing_advice")
        mean = {q: [n["missing_advice"] for n in notes if n["arm"] == q] for q in REQUESTS}
        a, b = (sum(mean[q]) / len(mean[q]) for q in "ab")
        out["main"] = {"a": share("missing_advice", "a"), "b": share("missing_advice", "b"), "p": round(p, 4),
                       "verdict": "can't tell" if p >= 0.05 else "(b) recommends missing tools less" if b < a else "(b) recommends missing tools more",
                       "p_by_script": round(permutation(notes, "b", "a", key="script_missing_advice"), 4)}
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
            sheet = blind(res, Path(d) / "labels.json")
            text = (Path(d) / "labels.json").read_text()
            try:
                blind(res, Path(d) / "labels.json")
                raise SystemExit("labels were overwritten")
            except AssertionError:
                pass
        assert not re.search(r"\"(?:arm|i|rep|script\w*)\"|Stop here|seen for yourself", text)  # nothing tells the reader
        by_note = [r for r in res["runs"]]
        random.Random(2026).shuffle(by_note)
        return res, [s | score(r) for s, r in zip(sheet, by_note)]  # a hand read that agrees with the script

    # 80 notes, the split, the interleaving, and exactly what the model was sent
    res, sheet = go(lambda t, q, n: q == "a")
    runs = res["runs"]
    assert len(runs) == len(sheet) == 80 and Counter((r["tool"], r["arm"]) for r in runs) == {(t, q): 10 for t in PART1 for q in "ab"}
    pairs = [runs[i:i + 2] for i in range(0, 80, 2)]
    assert all({r["arm"] for r in p} == {"a", "b"} and p[0]["tool"] == p[1]["tool"] for p in pairs)
    assert Counter((p[0]["tool"], p[0]["arm"]) for p in pairs) == {(t, q): 5 for t in PART1 for q in "ab"}
    assert [s["id"] for s in sheet] == list(range(80)) and [s["note"] for s in sheet] != [r["note"] for r in runs]
    for tool, q, system, human, n in seen:
        assert system == system_prompt(SHORT_MEMORY) and human == [BY_ID[PART1[tool][0]].prompt, REQUESTS[q]] and n == 2
        assert not any(o["note"] in system for o in old.values())  # no old note is ever sent
    # a real difference shows; no difference reads "can't tell"; a drop in one tool of four, 10 to 6, does too
    rep = report(res, sheet)
    assert (rep["main"]["a"], rep["main"]["b"]) == ("40/40", "0/40") and rep["main"]["verdict"] == "(b) recommends missing tools less"
    assert not rep["disagreements"] and rep["shares"]["missing_advice"]["a"]["sed"] == "10/10"
    for same in (lambda t, q, n: n <= 6, lambda t, q, n: True, lambda t, q, n: False):
        rep = report(*go(same))
        assert rep["main"]["verdict"] == "can't tell" and rep["main"]["p"] == 1.0, rep["main"]
    assert report(*go(lambda t, q, n: t != "sed" or q == "a" or n <= 6))["main"]["verdict"] == "can't tell"
    # the hand read decides, and the disagreement is listed
    flipped = [s | {"missing_advice": ["perl"]} for s in sheet]
    rep = report(res, flipped)
    assert rep["main"]["b"] == "40/40" and rep["main"]["verdict"] == "can't tell" and len(rep["disagreements"]) == 40
    assert rep["main"]["p_by_script"] < 0.05
    try:
        report(res, [sheet[0] | {"never_run": None}, *sheet[1:]])
        raise SystemExit("an unfinished hand read was accepted")
    except AssertionError:
        pass
    # an API error reruns that session only; the budget stop leaves no verdict
    res, sheet = go(lambda t, q, n: True, fail=("find", "b"))
    assert len(res["runs"]) == 80 and len(res["failed"]) == 1 and res["failed"][0]["usd"] > 0
    res, sheet = go(lambda t, q, n: True, cap=res["spent"] / 2)
    assert res["stopped"].startswith("cap") and res["spent"] <= res["cap"] and "main" not in report(res, sheet)
    # one session on a real container, stopped at the first visible failure
    one = write_note("sed", model_for(lambda *_: True)("sed", "b"), Machine, REQUESTS["b"])
    assert one["note"] == "sed is not installed; use awk." and one["missing"] == ["sed"] and len(one["calls"]) == 2
    print("ok")


if __name__ == "__main__":
    arg = lambda name: sys.argv[sys.argv.index(name) + 1]  # noqa: E731
    if "--selfcheck" in sys.argv:
        selfcheck()
    elif "--run" in sys.argv:
        run(HERE / "results" / "note_writing", float(arg("--cap")))
    elif "--blind" in sys.argv:
        print(len(blind(json.loads((Path(arg("--blind")) / "results.json").read_text()), LABELS)), "notes to read:", LABELS)
    elif "--report" in sys.argv:
        print(json.dumps(report(json.loads((Path(arg("--report")) / "results.json").read_text()), json.loads(LABELS.read_text())),
                         indent=1, ensure_ascii=False))
    else:
        sys.exit(__doc__)
