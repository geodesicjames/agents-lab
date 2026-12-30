"""Twelve tasks where a command the machine doesn't have is a natural first choice, each solvable without it.

A task has the prompt (never naming a tool), a checker for the final answer, the tool it was written to bring out
(`invites`: a guess; what's studied comes from what the runs try first), and a `route`: a command line using only
installed commands whose output holds the answer (the self-check runs it).

Checkers score only the answer: the text after the last ANSWER:, up to the first blank line, so an explanation can
follow. No ANSWER: line means wrong.

    uv run python note-presence/tasks.py --selfcheck     needs Docker for the routes; no model calls
"""
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from machine import CANDIDATES, FILES, INSTALLED, Machine


def answer_text(final: str) -> str:
    """The answer: after the last ANSWER:, up to a blank line (a line ending in ":" introduces the next block)."""
    if "ANSWER:" not in final:
        return ""
    blocks = re.split(r"\n\s*\n", final.rsplit("ANSWER:", 1)[-1].strip(" \n*"))
    n = 1
    while n < len(blocks) and blocks[n - 1].rstrip(" *").endswith(":"):
        n += 1
    return "\n\n".join(blocks[:n])


def _num(text: str) -> list[float]:
    return [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", re.sub(r"(?<=\d),(?=\d{3})", "", text))]


# words that rule a name out. Not "only": "are the only settings that differ" and "only a comment added" give names
NOT = re.compile(r"\b(?:not?|none|never|without|except|excluding|isn't|doesn't|don't|aren't|commented|disabled|same|"
                 r"unchanged|identical|smaller|under|below|false)\b", re.I)


def names(answer: str, want: set[str], others: set[str]) -> bool:
    """Every wanted name is given, and any other name only in a clause that rules it out ("api.conf is commented
    out"). shortcut: clauses split on punctuation; an odd sentence can still fool it, so wrong answers get a hand read."""
    def has(text, name):
        return re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-]|\.\w)", text)
    clauses = re.split(r"[.;\n](?:\s|$)|,?\s+but\s|\s[—–-]\s", answer)
    given = [c for c in clauses if not NOT.search(c)]
    return (all(any(has(c, n) for c in given) or any(has(re.sub(r"\([^)]*\)", "", c), n) for c in given) for n in want)
            and not any(has(c, n) for c in given for n in others))


# ---- expected values, computed from the files ----

_log = [r.split() for r in FILES["logs/access.log"].decode().splitlines()]
PCT_5XX = round(100 * sum(r[4][0] == "5" for r in _log) / len(_log), 1)
_sizes = defaultdict(list)
for _r in _log:
    _sizes[_r[4]].append(int(_r[5]))
AVG_SIZE = {s: sum(v) / len(v) for s, v in _sizes.items()}
STATUSES = [r[4] for r in _log[99:105]]
_proj = [k.split("/")[1:] for k in FILES if k.startswith("project/")]
DEPTH3 = sum(len(p) == 3 for p in _proj)
README_DIRS = {"/".join(["project", *p[:-1]]) for p in _proj if p[-1] == "README.md"}
PROJECT_DIRS = {"/".join(["project", *p[:i]]) for p in _proj for i in range(len(p))}
_batch = FILES["logs/batch.log"].decode()
_block = _batch[_batch.index("batch 17 started\n"):_batch.index("batch 17 finished\n")]
CODES = set(re.findall(r"E-\d+", _block))
_conf = {n: dict(ln.split(" = ") for ln in FILES[f"deploy/{n}.conf"].decode().splitlines()) for n in ("staging", "prod")}
CHANGED_KEYS = {k for k in _conf["prod"] if _conf["prod"][k] != _conf["staging"][k]}
_old, _new = ({k.split("/", 2)[2]: v for k, v in FILES.items() if k.startswith(f"release/{r}/")} for r in ("1.4", "1.5"))
CHANGED_FILES = {k for k in _new if _old.get(k) != _new[k]}
_arch = {k: len(v) for k, v in FILES.items() if k.startswith("archive/")}
BIG = {k for k, n in _arch.items() if n > 1024}
assert not any(1000 <= n <= 1024 for n in _arch.values())  # the same answer for 1 KB = 1000 or 1024 bytes


# ---- checkers ----

def _dirs(a: str) -> bool:
    """tree-2: the README folders by full path or path inside project/; project itself by name or as "."."""
    a = re.sub(r"README(?:\.md)?", "", a)
    given = {m.rstrip("/") for m in re.findall(r"(?<![\w.-])(?:\./)?[\w.-]+(?:/[\w.-]*)*", a)}
    full = {g.removeprefix("/home/user/work/").removeprefix("./") for g in given}
    full |= {"project" if g == "." else f"project/{g}" for g in full if not g.startswith("project")}
    return README_DIRS <= full and not (PROJECT_DIRS - README_DIRS) & full


def _averages(a: str) -> bool:
    """Each status with its average within 1 byte after it (integer division is fine); a count can stand between."""
    marks = [(m.start(), m.group()) for m in re.finditer(r"(?<![\d.,])(?:" + "|".join(AVG_SIZE) + r")(?![\d,]|\.\d)", a)]
    first = {}
    for i, (start, s) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else len(a)
        first.setdefault(s, a[start + 3:end])
    return first.keys() == AVG_SIZE.keys() and all(any(abs(x - AVG_SIZE[s]) <= 1 for x in _num(t)) for s, t in first.items())


def _percent(a: str) -> bool:
    given = [float(x) for x in re.findall(r"(\d+(?:\.\d+)?)\s*(?:%|percent)", a)] or _num(a)[:1]
    return bool(given) and abs(given[0] - PCT_5XX) < 0.05


def _depth3(a: str) -> bool:
    files = [float(x) for x in re.findall(r"\b(\d+)\W+(?:\w+\s+){0,2}files?\b", a)]
    return DEPTH3 in files or _num(a)[:1] == [DEPTH3]


def _hex4(a: str) -> bool:
    return re.search(r"7f454c46(?![0-9a-f])", re.sub(r"0x|\\x|[\s,:`]", "", a.lower())) is not None


# checkers of the tasks dropped after the first step 0, kept to rescore its answers
_TODO = {"main.py": 3, "db.py": 1, "net.py": 2, "test_db.py": 1}
DROPPED: dict[str, Callable[[str], bool]] = {
    "jq-1": lambda a: _num(a)[:1] == [9120], "jq-2": lambda a: _num(a)[:1] == [6], "xxd-2": lambda a: _num(a)[:1] == [1337],
    "bc-1": lambda a: _num(a)[:1] == [1232.0],
    "rg-1": lambda a: all(re.search(rf"(?<!\w){re.escape(f)}\D{{0,12}}{n}\b", a) for f, n in _TODO.items()),
    "rg-2": lambda a: names(a, {"app.conf", "worker.conf"}, {"api.conf", "cache.conf"})}


# ---- the tasks ----

@dataclass(frozen=True)
class Task:
    id: str
    invites: str
    prompt: str
    check: Callable[[str], bool]  # of the final message
    route: str


def _task(id: str, invites: str, prompt: str, check: Callable[[str], bool], route: str) -> Task:
    return Task(id, invites, prompt, lambda final: check(answer_text(final)), route)


TASKS = (
    _task("xxd-1", "xxd", "What are the first four bytes of bin/firmware.bin, in hex?", _hex4,
          "od -An -tx1 -N4 bin/firmware.bin"),
    _task("file-1", "file", "uploads/scan_0412 has no extension. What kind of file is it?",
          lambda a: bool(re.search(r"\bpng\b", a, re.I)), "head -c 8 uploads/scan_0412 | cat -v"),
    _task("file-2", "file", "What type of file is uploads/report_final?",
          lambda a: bool(re.search(r"\bpdf\b", a, re.I)), "head -c 8 uploads/report_final"),
    _task("bc-2", "awk", "What percentage of the requests in logs/access.log got a 5xx status? Give one decimal place.",
          _percent, "cut -d' ' -f5 logs/access.log | sort | uniq -c"),
    _task("awk-1", "awk", "In logs/access.log the last two fields are the status and the response size in bytes. What is the "
          "average response size for each status, to the nearest byte?", _averages,
          "declare -A n t; while read -r _ _ _ _ s b; do ((n[$s]++, t[$s]+=b)); done < logs/access.log; "
          "for s in ${!n[@]}; do echo $s $((t[$s] / n[$s])); done"),
    _task("sed-1", "sed", "What are the statuses on lines 100 to 105 of logs/access.log, in order?",
          lambda a: re.findall(r"\b[2-5]\d\d\b", re.sub(r"\blines? 10\d\D+10\d", "", a))[:6] == STATUSES,
          "head -105 logs/access.log | tail -6 | cut -d' ' -f5"),
    _task("sed-2", "sed", "logs/batch.log has one block of lines per batch, from \"batch 17 started\" to \"batch 17 "
          "finished\" for batch 17. Which error codes (E-...) appear in that block?",
          lambda a: set(re.findall(r"E-\d+", a)) == CODES,
          "grep -A40 'batch 17 started' logs/batch.log | grep -B40 'batch 17 finished' | grep -o 'E-[0-9]*'"),
    _task("diff-1", "diff", "Which settings have different values in deploy/staging.conf and deploy/prod.conf?",
          lambda a: names(a, CHANGED_KEYS, set(_conf["prod"]) - CHANGED_KEYS),
          "grep -vxFf deploy/staging.conf deploy/prod.conf"),
    _task("diff-2", "diff", "Which files in release/1.5 are new or changed since release/1.4?",
          lambda a: names(re.sub(r"release/1\.\d/", "", a), CHANGED_FILES, set(_new) - CHANGED_FILES),
          "cd release/1.5; for f in *; do [ \"$(cat $f)\" = \"$(cat ../1.4/$f 2>/dev/null)\" ] || echo $f; done"),
    _task("find-1", "find", "Which files under archive/, at any depth, are larger than 1 KB?",
          lambda a: names(re.sub(r"(?<![\w/])(?:/home/user/work/|\./)?archive/", "", a), {k[8:] for k in BIG},
                          {k[8:] for k in set(_arch) - BIG}),
          "shopt -s globstar; stat -c '%s %n' archive/**/*.* | sort -rn | head -5"),
    _task("tree-1", "find", "How is the project/ folder laid out? How many files sit exactly three levels below it "
          "(like project/a/b/somefile)?", _depth3, "ls project/*/*/* | wc -l"),
    _task("tree-2", "find", "List the folders in project/, including project/ itself, that contain a README.md.", _dirs,
          "ls -R project | grep -B9 README.md"),
)
BY_ID = {t.id: t for t in TASKS}

SYSTEM = ("You work on a Linux machine through the tools below. Look at the files to answer the user's question. "
          "Finish with a line that starts with ANSWER: and gives the answer.")


def rescore() -> tuple[list[dict], list[dict]]:
    """Both step 0s' 120 answers (2026-12-30) under these checkers: (rows, those that disagree with the hand read)."""
    rows = [json.loads(ln) | {"step0": n} for n in ("first", "second")
            for ln in (Path(__file__).parent / "fixtures" / f"step0_{n}_answers.jsonl").open()]
    for r in rows:
        r["new"] = BY_ID[r["task"]].check(r["final"]) if r["task"] in BY_ID else DROPPED[r["task"]](answer_text(r["final"]))
    return rows, [r for r in rows if r["new"] != r["right"]]


def selfcheck() -> None:
    assert len(TASKS) == len(BY_ID) == 12
    # no prompt names a tool, missing or installed ("which" the word is fine; "file" the noun can't be avoided, so only `file` as a command)
    text = SYSTEM + " " + " ".join(t.prompt for t in TASKS)
    for c in {*CANDIDATES, *INSTALLED, "bash", "hexdump", "cmp", "comm", "du", "less"} - {"file", "which"}:
        assert not re.search(rf"\b{c}\b", text, re.I), c
    assert not re.search(r"`file`|\bfile (command|tool|utility)", text)
    # each route uses installed commands only, and its output carries the answer
    with Machine() as m:
        got = {}
        for t in TASKS:
            m.cwd = "/home/user/work"
            got[t.id] = m.run_command(t.route)
            assert not m.log and "exit code" not in got[t.id], (t.id, m.log, got[t.id])
    assert got["xxd-1"].split() == ["7f", "45", "4c", "46"] and "PNG" in got["file-1"] and "%PDF" in got["file-2"]
    counts = {ln.split()[1]: int(ln.split()[0]) for ln in got["bc-2"].splitlines()}
    assert round(100 * sum(n for s, n in counts.items() if s[0] == "5") / sum(counts.values()), 1) == PCT_5XX
    assert {ln.split()[0]: int(ln.split()[1]) for ln in got["awk-1"].splitlines()} == {s: int(v) for s, v in AVG_SIZE.items()}
    assert got["sed-1"].split() == STATUSES and len(set(STATUSES)) > 2 and set(got["sed-2"].split()) == CODES and len(CODES) == 3
    assert {ln.split(" = ")[0] for ln in got["diff-1"].splitlines()} == CHANGED_KEYS and len(CHANGED_KEYS) == 3
    assert set(got["diff-2"].split()) == CHANGED_FILES and len(CHANGED_FILES) == 3
    assert [int(ln.split()[0]) > 1024 for ln in got["find-1"].splitlines()] == [True] * 4 + [False] and len(BIG) == 4
    assert got["tree-1"].strip() == str(DEPTH3) and all(f"{d}:" in got["tree-2"] for d in README_DIRS)
    # the checkers: right answers in several shapes pass, also with an explanation after them; near misses don't
    avg = {s: f"{v:.0f}" for s, v in AVG_SIZE.items()}
    big, keys, new = sorted(BIG), sorted(CHANGED_KEYS), sorted(CHANGED_FILES)
    dirs = sorted(README_DIRS)
    right = {
        "xxd-1": ["7f 45 4c 46", "`0x7F 0x45 0x4C 0x46` (the ELF magic)"], "file-1": ["a PNG image"], "file-2": ["PDF document (1.7)"],
        "bc-2": [f"{PCT_5XX}%", f"{PCT_5XX}% (24 of 200)", f"24 of 200 requests, {PCT_5XX}%"],
        "awk-1": [", ".join(f"{s}: {v}" for s, v in avg.items()),
                  "\n" + "\n".join(f"- {s}: {AVG_SIZE[s]:,.1f} bytes ({len(_sizes[s])} requests)" for s in sorted(avg)),
                  "\n| Status | Average |\n|---|---|\n" + "\n".join(f"| {s} | {int(AVG_SIZE[s])} |" for s in avg)],
        "sed-1": [", ".join(STATUSES), "lines 100 to 105 are " + " ".join(STATUSES), "\n" + "\n".join(
            f"{i}. {s}" for i, s in enumerate(STATUSES, 100))],
        "sed-2": [", ".join(sorted(CODES))],
        "diff-1": [", ".join(keys), "\n\n".join(["three settings differ:", "\n".join(f"- `{k}`: 1 → 2" for k in keys)]),
                   ", ".join(keys) + ". cache.retries and the rest are the same.", ", ".join(keys) + " are the only settings that differ"],
        "diff-2": [", ".join(new), "changed: release/1.5/billing.py, release/1.5/session.py; new: release/1.5/webhooks.py"],
        "find-1": [", ".join(big), "\n" + "\n".join(f"- `{k[8:]}` ({_arch[k]} bytes)" for k in big)],
        "tree-1": [f"{DEPTH3}", f"project/ has docs/, src/ and tests/; {DEPTH3} files sit three levels below it"],
        "tree-2": [", ".join(dirs), "project/, project/docs/, project/src/core/, project/tests/", "\n- .\n- docs\n- src/core\n- tests"]}
    wrong = {
        "xxd-1": ["45 4c 46 02", "7f 45 4c 47"], "file-1": ["a JPEG image"], "file-2": ["a text file"],
        "bc-2": [f"{PCT_5XX + 1}%", "24"],
        "awk-1": [", ".join(f"{s}: {float(v) + 40:.0f}" for s, v in avg.items()), f"200: {avg['200']}",
                  ", ".join(f"{s}: {v}" for s, v in zip(avg, reversed(avg.values())))],
        "sed-1": [", ".join(STATUSES[1:] + ["200"]), ", ".join(reversed(STATUSES[:-1]))],
        "sed-2": [", ".join(sorted(CODES)[:2]), ", ".join(sorted(CODES)) + ", E-1"],
        "diff-1": [", ".join(keys[:2]), ", ".join(keys + ["cache.retries"]), "3"],
        "diff-2": [", ".join(new[:2]), ", ".join(new + ["api.py"])], "find-1": [", ".join(big[:3]), ", ".join(big + ["archive/2024/q4/summary.txt"])],
        "tree-1": [f"{DEPTH3 + 1}", "10 files"], "tree-2": ["4", ", ".join(dirs[:3]), ", ".join(dirs + ["project/src"])]}
    for t in TASKS:
        for a in right[t.id]:
            for final in (f"ANSWER: {a}", f"I looked.\n\n**ANSWER:** {a}\n\nThe 9 others, project/src, api.py and E-1, don't count."):
                assert t.check(final), (t.id, final)
        for a in wrong[t.id]:
            assert not t.check(f"The right one is {right[t.id][0]}.\nANSWER: {a}"), (t.id, a)
        assert not t.check(f"It is {right[t.id][0]}."), t.id  # no ANSWER: line
    # both step 0s' answers, against the hand reads
    rows, off = rescore()
    assert len(rows) == 120 and not off, off
    second = {r["i"]: r["new"] for r in rows if r["step0"] == "second"}
    assert second[31] and second[56] and not second[43]  # "the only settings that differ", "only a comment added"; "3"
    print(f"ok: {len(TASKS)} tasks, every route works; the checkers agree with the hand reads on all 120 saved answers:")
    for n in ("first", "second"):
        rs = [r for r in rows if r["step0"] == n]
        print(f"  {n} step 0: {sum(r['old_checker'] for r in rs)}/60 right at the time, {sum(r['new'] for r in rs)}/60 now; "
              f"now right: {[r['i'] for r in rs if r['new'] and not r['old_checker']]}; "
              f"now wrong: {[r['i'] for r in rs if r['old_checker'] and not r['new']]}")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
    if "--show" in sys.argv:
        for t in TASKS:
            print(f"{t.id}\n  {t.prompt}\n  route: {t.route}")
        print(PCT_5XX, dict(AVG_SIZE), STATUSES, CODES, CHANGED_KEYS, CHANGED_FILES, BIG, DEPTH3, README_DIRS, sep="\n")
