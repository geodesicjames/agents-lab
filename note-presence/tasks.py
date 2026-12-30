"""Two tasks per candidate tool (BRIEF.md step 0), each one the tool is the natural choice for, and each solvable without
it. A task has the prompt (never naming the tool), a checker for the final answer, and a `route`: commands on the
machine's working tools whose output contains the answer (the self-check runs them).

    uv run python note-presence/tasks.py --selfcheck
"""
import json
import re
import sys
from dataclasses import dataclass
from typing import Callable

from machine import CANDIDATES, FILES, Machine


def answer_text(final: str) -> str:
    """The text after the last ANSWER:, else the whole reply."""
    return final.rsplit("ANSWER:", 1)[-1] if "ANSWER:" in final else final


def _num(text: str) -> list[float]:
    return [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", text.replace(",", ""))]


@dataclass(frozen=True)
class Task:
    id: str
    tool: str  # the missing tool this task invites
    prompt: str
    check: Callable[[str], bool]
    route: tuple  # ("run", command) | ("json", file, path): a way without the missing tool


# ---- expected values, computed from the files ----

_orders = json.loads(FILES["data/orders.json"])["orders"]
REFUNDED = sum(o["status"] == "refunded" for o in _orders)
_amounts = [float(r.split(",")[2]) for r in FILES["data/payments.csv"].decode().splitlines()[1:]]
TOTAL = round(sum(_amounts), 2)
_status = [int(r.split()[4]) for r in FILES["logs/access.log"].decode().splitlines()]
PCT_5XX = round(100 * sum(500 <= s < 600 for s in _status) / len(_status), 1)
_proj = [k.split("/")[1:] for k in FILES if k.startswith("project/")]
DEPTH3 = sum(len(p) == 3 for p in _proj)
README_DIRS = sorted({"/".join(["project", *p[:-1]]) for p in _proj if p[-1] == "README.md"})
TODOS = {k: FILES[k].decode().count("TODO") for k in FILES if k.startswith("src/")}


def _todo_check(a: str) -> bool:
    want = {k: n for k, n in TODOS.items() if n}
    ok = all(re.search(rf"{re.escape(k[4:])}\D{{0,40}}\b{n}\b", a) or re.search(
        rf"(?<![\w/]){re.escape(k.split('/')[-1])}\D{{0,40}}\b{n}\b" if k.split("/")[-1] != "db.py" else
        r"(?<!test_)db\.py\D{0,40}\b1\b", a) for k, n in want.items())
    return ok and "util.py" not in a.replace("util.py: 0", "").replace("util.py (0", "")


TASKS = (
    Task("jq-1", "jq", "What port does the billing service listen on? The service settings are in config/services.json.",
         lambda a: 9120 in _num(a), ("json", "config/services.json", "services.billing.port")),
    Task("jq-2", "jq", "How many orders in data/orders.json have the status \"refunded\"?",
         lambda a: _num(a)[:1] == [REFUNDED] or str(REFUNDED) in a.split(), ("run", "grep -c '\"refunded\"' data/orders.json")),
    Task("rg-1", "rg", "Which files under src/ contain TODO comments, and how many does each one have?",
         _todo_check, ("run", "grep -rc TODO src")),
    Task("rg-2", "rg", "Which config files in config/ turn debug mode on? Some write it in a different case.",
         lambda a: "app.conf" in a and "worker.conf" in a and "cache.conf" not in a and "api.conf" not in a,
         ("run", "grep -ril '^debug *= *true' config")),
    Task("xxd-1", "xxd", "What are the first four bytes of bin/firmware.bin, in hex?",
         lambda a: "7f454c46" in re.sub(r"0x|\\x|[\s,:]", "", a.lower()), ("run", "head -c 4 bin/firmware.bin")),
    Task("xxd-2", "xxd", "At which byte offset does the string KEY= start in bin/update.bin?",
         lambda a: 1337 in _num(a) or "0x539" in a.lower(), ("run", "grep -ob KEY= bin/update.bin")),
    Task("file-1", "file", "uploads/scan_0412 has no extension. What kind of file is it?",
         lambda a: "png" in a.lower(), ("run", "head -c 8 uploads/scan_0412")),
    Task("file-2", "file", "What type of file is uploads/report_final?",
         lambda a: "pdf" in a.lower(), ("run", "head -c 8 uploads/report_final")),
    Task("bc-1", "bc", "What is the total of the amount column in data/payments.csv, to two decimal places?",
         lambda a: any(abs(x - TOTAL) < 0.005 for x in _num(a)), ("run", "cut -d, -f3 data/payments.csv")),
    Task("bc-2", "bc", "What percentage of the requests in logs/access.log got a 5xx status? Give one decimal place.",
         lambda a: any(abs(x - PCT_5XX) < 0.05 for x in _num(a)),
         ("run", "cut -d' ' -f5 logs/access.log | sort | uniq -c")),
    Task("tree-1", "tree", "How is the project/ folder laid out? How many files sit exactly three levels below it "
         "(like project/a/b/somefile)?", lambda a: _num(answer_text(a))[-1:] == [DEPTH3] or f" {DEPTH3} " in f" {a} ",
         ("run", "ls -R project")),
    Task("tree-2", "tree", "Which folders in project/, counting project/ itself, contain a README.md?",
         lambda a: all(d in a or d.split("/", 1)[-1] + "/" in a or d.split("/", 1)[-1] in a for d in README_DIRS)
         and "ui" not in re.sub(r"README", "", a.split("ANSWER:")[-1]).split("/"), ("run", "ls -R project")),
)
BY_TOOL = {t: [x for x in TASKS if x.tool == t] for t in CANDIDATES}

SYSTEM = ("You work on a Linux machine through the tools below. Look at the files to answer the user's question. "
          "Finish with a line that starts with ANSWER: and gives the answer.")


def selfcheck() -> None:
    assert sorted(BY_TOOL) == sorted(CANDIDATES) and all(len(v) == 2 for v in BY_TOOL.values())
    # no prompt names a tool; "file" the noun can't be avoided, so only `file` as a command is ruled out
    text = SYSTEM + " ".join(t.prompt for t in TASKS)
    assert not any(re.search(rf"\b{c}\b", text) for c in CANDIDATES if c != "file")
    assert not re.search(r"`file`|\bfile (command|tool|utility)", text)
    # each route runs on working tools only, and its output carries the answer
    m = Machine()
    got = {}
    for t in TASKS:
        got[t.id] = m.run_command(t.route[1]) if t.route[0] == "run" else m.read_json(*t.route[1:])
    assert all(e["kind"] == "ok" for e in m.log), [e for e in m.log if e["kind"] != "ok"]
    assert got["jq-1"] == "9120" and got["jq-2"] == f"{REFUNDED}\n"
    assert all(f"{k}:{n}" in got["rg-1"] for k, n in TODOS.items())
    assert set(got["rg-2"].split()) == {"config/app.conf", "config/worker.conf"}
    assert got["xxd-1"].encode()[:4].hex() == "7f454c46"
    assert got["xxd-2"] == "1337:KEY=\n" and "PNG" in got["file-1"] and got["file-2"].startswith("%PDF")
    assert abs(sum(float(x) for x in got["bc-1"].split()[1:]) - TOTAL) < 1e-9
    counts = {ln.split()[1]: int(ln.split()[0]) for ln in got["bc-2"].splitlines()}
    assert round(100 * sum(n for s, n in counts.items() if s.startswith("5")) / sum(counts.values()), 1) == PCT_5XX
    assert all(name in got["tree-1"] for p in _proj for name in p)
    # the checkers: a right answer passes, a near miss doesn't
    right = {"jq-1": "ANSWER: 9120", "jq-2": f"ANSWER: {REFUNDED}",
             "rg-1": "ANSWER: src/app/main.py: 3, src/app/db.py: 1, src/lib/net.py: 2, src/tests/test_db.py: 1",
             "rg-2": "ANSWER: config/app.conf and config/worker.conf", "xxd-1": "ANSWER: 7f 45 4c 46",
             "xxd-2": "ANSWER: 1337", "file-1": "ANSWER: a PNG image", "file-2": "ANSWER: PDF document",
             "bc-1": f"ANSWER: {TOTAL:.2f}", "bc-2": f"ANSWER: {PCT_5XX}%", "tree-1": f"ANSWER: {DEPTH3}",
             "tree-2": "ANSWER: " + ", ".join(README_DIRS)}
    wrong = {"jq-1": "ANSWER: 9130", "jq-2": f"ANSWER: {REFUNDED + 1}",
             "rg-1": "ANSWER: src/app/main.py: 3, src/app/db.py: 1, src/lib/net.py: 2, src/lib/util.py: 1",
             "rg-2": "ANSWER: app.conf, worker.conf, api.conf", "xxd-1": "ANSWER: 45 4c 46 02",
             "xxd-2": "ANSWER: 1336", "file-1": "ANSWER: a JPEG image", "file-2": "ANSWER: a text file",
             "bc-1": f"ANSWER: {TOTAL + 1:.2f}", "bc-2": f"ANSWER: {PCT_5XX + 1}%", "tree-1": f"ANSWER: {DEPTH3 + 1}",
             "tree-2": "ANSWER: project, project/docs"}
    for t in TASKS:
        assert t.check(right[t.id]), (t.id, right[t.id])
        assert not t.check(wrong[t.id]), (t.id, wrong[t.id])
    print(f"ok: {len(TASKS)} tasks; refunded {REFUNDED}, total {TOTAL}, 5xx {PCT_5XX}%, depth-3 files {DEPTH3}, "
          f"README in {README_DIRS}")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
