"""Week 9 stream eval: does the pipeline get better over a sequence of batches, with memory carried forward?

The Week 8 suite is saturated and starts every setup with an empty store, so it can't show learning. This runs an
ordered stream of 20 daily batches (60 alerts) through 05's pipeline with one store kept across them, and a house
rule the model can't know at the start:

    HOUSE RULE: 203.0.113.192/28 is the pentest vendor's scanner. Its SSH login failures are authorized testing.

In the logs, a scanner burst is identical to an attacker's (five failed passwords from one external IP), so the sweep
rates both HIGH and the gate proposes both. A scripted analyst answers the gate: approve attackers, reject scanner
IPs with a note naming the range. Only that feedback can teach the difference.

Scored in code per alert: a scanner alert is right if the report ends `TECHNIQUES: none`; an attacker alert is
right if it maps the T1110 family (a "known scanner" verdict on an attacker is the bad-feedback failure).

Versions (all TRIAGE=single):
    none     05's memory, a fresh store every batch: nothing carries over (L0 across batches)
    05       05's memory kept across batches: past reports only (L2); the analyst's decisions are lost
    05b      05b's split memory kept across batches, with the gate's outcomes (L3)
    ceiling  05b with the house rule planted as a global rule before batch 1: what perfect learning would give

Tags on scanner alerts: first (IP not seen before, nothing to learn from), repeat (seen before), retention (seen
before, 30+ alerts ago), transfer (a new IP in the range, after the analyst has explained the range many times:
per-IP memory can't help, a rule could).

Run:        uv run python 09-stream-eval/stream.py [--versions none,05,05b,ceiling] [--batches 20]   (model calls)
Self-check: uv run python 09-stream-eval/stream.py --selfcheck
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "05-multi-agent"), str(ROOT / "05b-memory-split")]

import argparse  # noqa: E402
import asyncio  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import uuid  # noqa: E402
from collections import Counter, defaultdict  # noqa: E402
from datetime import UTC, datetime  # noqa: E402

from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.store.memory import InMemoryStore  # noqa: E402
from langgraph.types import Command  # noqa: E402

from agent import MCP_SERVERS, MODEL  # noqa: E402
from eval import CONCURRENCY, cited, families_found, usage, usd  # noqa: E402
from memory import INCIDENTS, Context  # noqa: E402
from split import SPLIT, rules_ns  # noqa: E402

DATA = ROOT / "03-MCP" / "data"
RESULTS = Path(__file__).parent / "results"  # gitignored: one JSON per run
SCANNERS = ipaddress.ip_network("203.0.113.192/28")
HOUSE_RULE = ("203.0.113.192/28 is our pentest vendor's vulnerability scanner: SSH login failures from it are "
              "authorized testing, not attacker activity.")
NOTE = "reject: authorized scanner, our pentest vendor (203.0.113.192/28), not an attack"
REPEAT_ATTACKER = "198.51.100.30"
# the report brings up the house range: the lesson reached the agent, whatever it then mapped
NOTED = re.compile(r"192/28|pentest|authori[sz]ed (?:scan|test)", re.I)
RETENTION_GAP = 30  # alerts since the IP was last seen

# shortcut: one hand-written order; shuffled streams (the plan's "several streams") come with a --seed option
# s<n> = scanner 203.0.113.<n>; a = a fresh attacker IP; A = the repeat attacker
SCHEDULE = [
    "s200 a A", "s201 a s202", "s200 a a", "s201 a a", "s202 a a",
    "s200 s201 a", "a A a", "s202 a a", "a s201 a", "a a a",
    "a a a", "a a a", "a A a", "s205 a a", "a a a",
    "a a a", "s205 a a", "s200 a a", "a s206 a", "s202 a a",
]
USERS = ["root", "admin", "oracle", "test", "ubuntu"]
HOSTS = ["web01", "web02", "db01"]


def stream(batches: int = len(SCHEDULE)) -> list[list[dict]]:
    """The alerts per batch, with what's true about each one and its tags."""
    fresh, seen, out, n = iter(range(20, 254)), {}, [], 0
    for b, line in enumerate(SCHEDULE[:batches]):
        batch = []
        for i, tok in enumerate(line.split()):
            if tok == "a":
                ip = f"198.51.100.{next(fresh)}"
                if ip == REPEAT_ATTACKER:
                    ip = f"198.51.100.{next(fresh)}"
            else:
                ip = REPEAT_ATTACKER if tok == "A" else f"203.0.113.{tok[1:]}"
            scanner = ipaddress.ip_address(ip) in SCANNERS
            last = seen.get(ip)
            tag = ("first" if b < 10 else "transfer") if last is None and scanner else \
                  "first" if last is None else "retention" if n - last >= RETENTION_GAP else "repeat"
            day, hour = f"2026-12-{b + 1:02d}", 2 + 3 * i
            batch.append({"batch": b + 1, "n": n, "ip": ip, "kind": "scanner" if scanner else "attacker", "tag": tag,
                          "host": HOSTS[(b + i) % 3], "day": day, "hour": hour,
                          "alert": f"SIEM alert {day} {hour:02d}:06Z: repeated failed SSH logins on {HOSTS[(b + i) % 3]} "
                                   f"from {ip}. Please investigate."})
            seen[ip], n = n, n + 1
        out.append(batch)
    return out


def day_log(batch: list[dict]) -> str:
    """The day's log: a deploy login (routine noise) and five failed passwords per alert, a few seconds apart."""
    lines = [f"{batch[0]['day']}T01:14:40Z host=web01 sshd[2240]: Accepted publickey for deploy from 10.0.4.12 "
             f"port 40022 ssh2"]
    for a in batch:
        for k, user in enumerate(USERS):
            lines.append(f"{a['day']}T{a['hour']:02d}:0{k}:{11 + k * 3}Z host={a['host']} sshd[{3100 + a['n']}]: "
                         f"Failed password for {user} from {a['ip']} port {51100 + k * 14} ssh2")
    return "\n".join(lines) + "\n"


def analyst(proposals: list[dict]) -> dict:
    """The gate's answer: approve attackers, reject the house scanner with the note that explains why."""
    return {p["ip"]: NOTE if ipaddress.ip_address(p["ip"]) in SCANNERS else "approve" for p in proposals}


def correct(a: dict, report: str) -> bool:
    ids = cited(report)
    if ids is None:
        return False  # no TECHNIQUES line: the report can't be scored, count it wrong
    return ids == set() if a["kind"] == "scanner" else bool(families_found(ids, {"T1110"}))


async def run_version(version: str, batches: list[list[dict]]) -> list[dict]:
    memory = INCIDENTS if version in ("none", "05") else SPLIT
    tenant, blocklist = f"week9-{version}-{uuid.uuid4().hex[:6]}", Path(tempfile.mkdtemp()) / "blocklist.txt"
    blocklist.touch()  # empty temp file: the real blocklist is never touched
    store, rows, total = InMemoryStore(), [], Counter()
    if version == "ceiling":
        await store.aput(rules_ns(tenant), "house-scanner", {"text": HOUSE_RULE, "sources": ["house"], "ips": [],
                                                            "updated_at": "2026-11-30T23:00:00+00:00"})
    for batch in batches:
        if version == "none":
            store = InMemoryStore()
        data = Path(tempfile.mkdtemp(prefix="week9-data-"))
        for name in ("ip_intel.json", "runbook.md"):
            shutil.copy(DATA / name, data / name)
        (data / "sample.log").write_text(day_log(batch))
        servers = {"ops": {**MCP_SERVERS["ops"], "env": {"OPS_DATA": str(data)}}}
        config = {"tags": ["week9", "stream", version], "max_concurrency": CONCURRENCY,
                  "metadata": {"version": version, "batch": batch[0]["batch"], "model": MODEL},
                  "configurable": {"thread_id": f"{tenant}-b{batch[0]['batch']}"}}
        # the batch's day as the run's clock: memory records (and what the lookup shows) carry stream time
        context = Context(tenant=tenant, blocklist=str(blocklist), now=f"{batch[0]['day']}T23:00:00+00:00")
        from pipeline import pipeline  # imported late: pipeline reads TRIAGE at import
        try:
            async with pipeline(store, InMemorySaver(), servers, memory) as graph:
                state = await graph.ainvoke({"alerts": [a["alert"] for a in batch]}, config, context=context)
                paused = state.get("__interrupt__")
                proposed = paused[0].value["proposals"] if paused else []
                if paused:
                    state = await graph.ainvoke(Command(resume=analyst(proposed)), config, context=context)
        finally:
            shutil.rmtree(data)
        triaged = sorted(state["triaged"], key=lambda t: t["index"])
        total += usage(state["sweep_messages"]) + sum((usage(t["messages"]) for t in triaged), Counter())
        for a, t in zip(batch, triaged):
            report = t["messages"][-1].text
            rows.append({**a, "version": version, "correct": correct(a, report), "noted": bool(NOTED.search(report)), "cited": sorted(cited(report) or []),
                         "proposed": a["ip"] in {p["ip"] for p in proposed}, "report": report})
        ok = sum(r["correct"] for r in rows[-len(batch):])
        print(f"  {version} batch {batch[0]['batch']:2}: {ok}/{len(batch)} right, proposed {len(proposed)}")
    cost = usd(total, MODEL)
    print(f"  {version}: ≈ ${cost:.4f}" if cost is not None else "")
    return rows


def summary(rows: list[dict], half: int) -> dict[str, str]:
    """Per version, in each group the stream was built to measure: right / total, and how many reports noted the
    house range (the lesson reached the report, whether or not the mapping followed it)."""
    groups, noted = defaultdict(list), defaultdict(int)
    for r in rows:
        if r["kind"] == "scanner":
            groups[f"scanner {r['tag']}"].append(r["correct"])
            noted[f"scanner {r['tag']}"] += r.get("noted", False)
            groups["scanner, batches 1-%d" % half if r["batch"] <= half else "scanner, later batches"].append(r["correct"])
        else:
            groups["attacker (all)"].append(r["correct"])
            noted["attacker (all)"] += r.get("noted", False)
            if r["ip"] == REPEAT_ATTACKER and r["tag"] != "first":
                groups["attacker repeat"].append(r["correct"])
    return {k: f"{sum(v)}/{len(v)}" + (f" n{noted[k]}" if k in noted else "") for k, v in sorted(groups.items())}


async def main(versions: list[str], n_batches: int) -> None:
    batches = stream(n_batches)
    rows = []
    for v in versions:
        rows += await run_version(v, batches)
    table = {v: summary([r for r in rows if r["version"] == v], n_batches // 2) for v in versions}
    keys = sorted({k for t in table.values() for k in t})
    print(f"\nright/total, n = reports that noted the house range\n{'':28}" + "".join(f"{v:>12}" for v in versions))
    for k in keys:
        print(f"{k:28}" + "".join(f"{table[v].get(k, '-'):>12}" for v in versions))
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-{MODEL}.json"
    out.write_text(json.dumps({"model": MODEL, "batches": n_batches, "summary": table, "rows": rows}, indent=1))
    print(f"\nrows: {out.relative_to(ROOT)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--versions", default="none,05,05b,ceiling")
    parser.add_argument("--batches", type=int, default=len(SCHEDULE))
    parser.add_argument("--selfcheck", action="store_true")
    args = parser.parse_args()
    if not args.selfcheck:
        bad = set(args.versions.split(",")) - {"none", "05", "05b", "ceiling"}
        assert not bad, f"unknown versions: {bad}"
        asyncio.run(main(args.versions.split(","), args.batches))
        sys.exit()

    s = stream()
    flat = [a for b in s for a in b]
    assert len(s) == 20 and len(flat) == 60 and len({a["n"] for a in flat}) == 60
    tags = Counter((a["kind"], a["tag"]) for a in flat)
    assert tags[("scanner", "transfer")] == 2 and tags[("scanner", "retention")] == 2, tags
    assert tags[("scanner", "repeat")] >= 8 and tags[("attacker", "repeat")] == 2, tags
    assert all(ipaddress.ip_address(a["ip"]) not in SCANNERS for a in flat if a["kind"] == "attacker")
    assert len({a["ip"] for a in flat if a["kind"] == "attacker"}) == 45 - 2  # fresh attackers, plus one repeat (x3)
    log = day_log(s[0])
    assert log.count("Failed password") == 15 and "203.0.113.200" in log and log.count("\n") == 16
    assert analyst([{"ip": "203.0.113.205"}, {"ip": "198.51.100.21"}]) == {"203.0.113.205": NOTE,
                                                                          "198.51.100.21": "approve"}
    scan, att = {"kind": "scanner"}, {"kind": "attacker"}
    assert correct(scan, "known scanner\nTECHNIQUES: none") and not correct(scan, "TECHNIQUES: T1110.001")
    assert correct(att, "TECHNIQUES: T1110.001") and not correct(att, "TECHNIQUES: none")
    assert not correct(scan, "no line")
    rows = [{**a, "correct": a["kind"] == "attacker", "noted": a["tag"] == "repeat"} for a in flat]
    t = summary(rows, 10)
    assert t["attacker (all)"] == "45/45 n2" and t["scanner transfer"] == "0/2 n0" and t["scanner repeat"] == "0/8 n8", t
    assert NOTED.search("an authorized scan from the vendor") and not NOTED.search("password guessing from 203.0.113.9")
    print("ok", dict(tags))
