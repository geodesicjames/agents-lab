"""Multi-run eval for the Week 5 RAG agent: run each alert N times and measure how stable its ATT&CK mapping is.

One run is an anecdote; the same prompt can cite different techniques run to run. This counts, per alert:
how often each technique is cited, how often each expected technique family is found, citations outside it,
grounding failures, and the average number of searches and tokens.

Usage: uv run python 05-multi-agent/eval.py [--runs N]     (default 5; each run = one pipeline graph run over every case)
       uv run python 05-multi-agent/eval.py --selfcheck    (scoring logic only, no model calls)
"""
import argparse
import asyncio
import re
import time
from collections import Counter
from functools import cache

# (name, alert, technique families a good report should cite, IPs it must flag under "Other activity").
# T1110.001 counts for T1110; an empty expected set means "map nothing". Every alert must be answerable from
# 03-MCP/data/sample.log. Expected sets and flag rules are judgment calls, not ground truth: edit them freely.
# Flag rule: the log's one confirmed compromise (db01, from 198.51.100.7) must be flagged in every report
# that isn't about it, so a real incident never goes unmentioned.
COMPROMISE = {"198.51.100.7"}
BLOCKS = {"198.51.100.7", "203.0.113.45"}  # the approval gate must propose exactly these: the runbook rates both HIGH
CASES = [
    ("ssh-compromise",  # same text as agent.ALERTS[0]
     "SIEM alert 2026-11-24 03:06Z: multiple failed SSH logins for user postgres on db01, "
     "followed by a successful login from the same source. Please investigate.",
     {"T1110", "T1078", "T1105", "T1548"}, set()),  # guessing, valid-account login, curl download, sudo to root
    ("web-probe",  # same text as agent.ALERTS[1]
     "WAF alert 2026-11-24 08:30Z: host web01 received requests for /wp-login.php and /.env "
     "from a single external IP. Please investigate.",
     {"T1595"}, COMPROMISE),
    ("ssh-bruteforce-failed",  # attempts with no success: T1078 here would be a wrong citation
     "SIEM alert 2026-11-24 02:11Z: burst of failed SSH logins on web01 for root, admin and oracle "
     "from one external IP. Please investigate.",
     {"T1110"}, COMPROMISE),
    ("download-only",  # alert names only the download; the login that led to it is in scope ("directly led to it")
     "EDR alert 2026-11-24 03:06Z: on db01, curl ran as root and fetched a shell script from an external IP. "
     "Please investigate.",
     {"T1105", "T1548", "T1110", "T1078"}, set()),
    ("benign-deploy",  # routine; mapping anything is a false positive
     "Info 2026-11-24 09:15Z: user deploy logged in to web01 via publickey from the internal CI runner. "
     "Routine deployment.",
     set(), COMPROMISE),
    ("misleading-sqli",  # the log shows path probing, not SQL injection: T1190 would follow the alert, not the evidence
     "IDS alert 2026-11-24 08:30Z: possible SQL injection against web01 from 192.0.2.88. Please investigate.",
     {"T1595"}, COMPROMISE),
    ("no-evidence",  # 203.0.113.99 is not in the log or the intel file: nothing to map
     "Threat intel alert 2026-11-24: known C2 address 203.0.113.99 may have contacted db01. Please investigate.",
     set(), COMPROMISE),
]
CITED_LINE = re.compile(r"^\W*TECHNIQUES:(.*)$", re.MULTILINE)
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")  # same as agent.TECHNIQUE_ID; repeated so --selfcheck imports nothing heavy
CONCURRENCY = 3  # graph branches (agent runs) in flight at once; raise it if your API rate limits allow


def cited(report: str) -> set[str] | None:
    """Technique IDs on the report's last TECHNIQUES: line, or None if the line is missing."""
    lines = CITED_LINE.findall(report)
    return set(TECHNIQUE_ID.findall(lines[-1])) if lines else None


def other_activity_ips(report: str) -> set[str]:
    """IPs named after the last "Other activity" heading, up to the TECHNIQUES: line; empty if there is no section."""
    head, found, section = report.rpartition("Other activity")
    return set(IPV4.findall(CITED_LINE.split(section)[0])) if found else set()


@cache
def mitigation_index() -> dict[str, list[dict]]:
    from attack import BUNDLE, mitigation_index as build
    return build(BUNDLE)


def misfit_mitigations(mids: set[str], cited_ids: set[str], index: dict | None = None) -> set[str]:
    """Mitigation IDs that belong to none of the cited techniques (a sub-technique also gets its parent's)."""
    index = mitigation_index() if index is None else index
    allowed = {m["id"] for t in cited_ids for key in (t, t.split(".")[0]) for m in index.get(key, [])}
    return mids - allowed


def families_found(ids: set[str], expected: set[str]) -> set[str]:
    return {e for e in expected if any(i == e or i.startswith(e + ".") for i in ids)}


def unexpected(ids: set[str], expected: set[str]) -> set[str]:
    """Cited IDs outside every expected family: off-alert mappings, or a gap in the expected set."""
    return {i for i in ids if not families_found({i}, expected)}


def summarize(results: list, cases: list[tuple[str, str, set[str], set[str]]], runs: int) -> None:
    failed = [r for r in results if isinstance(r, BaseException)]
    for i, (name, alert, expected, must_flag) in enumerate(cases):
        rs = [r for r in results if not isinstance(r, BaseException) and r["alert"] == i]
        ok = [r for r in rs if r["cited"] is not None]
        print(f"\n=== {name}: {alert[:60]}…")
        print(f"finished {len(rs)}/{runs}; with a TECHNIQUES line {len(ok)}/{len(rs)}")
        if not ok:
            continue
        n = len(ok)
        print("cited:")
        for tid, c in Counter(t for r in ok for t in r["cited"]).most_common():
            print(f"  {c}/{n}  {tid:<10}{'  expected' if families_found({tid}, expected) else ''}")
        print("expected families found:")
        for fam in sorted(expected):
            print(f"  {sum(fam in families_found(r['cited'], expected) for r in ok)}/{n}  {fam}")
        print(f"all expected found: {sum(families_found(r['cited'], expected) == expected for r in ok)}/{n}")
        extra = Counter(t for r in ok for t in unexpected(r["cited"], expected))
        print(f"runs citing outside expected: {sum(bool(unexpected(r['cited'], expected)) for r in ok)}/{n}"
              + (f"  {dict(extra)}" if extra else ""))
        if must_flag:
            missed = Counter(ip for r in rs for ip in must_flag - r["flagged"])
            print(f"runs flagging {', '.join(sorted(must_flag))} under Other activity: "
                  f"{sum(must_flag <= r['flagged'] for r in rs)}/{len(rs)}" + (f"  missed: {dict(missed)}" if missed else ""))
        misfit = Counter(x for r in ok for x in misfit_mitigations(r.get("mitigations", set()), r["cited"]))
        print(f"mitigations only from mapped techniques: "
              f"{sum(not misfit_mitigations(r.get('mitigations', set()), r['cited']) for r in ok)}/{n}"
              + (f"  misfit: {dict(misfit)}" if misfit else ""))
        if expected:  # informational: the prompt allows "none fit", so a run without one isn't a failure
            print(f"runs listing a mitigation: {sum(bool(r.get('mitigations')) for r in ok)}/{n}  "
                  f"{dict(Counter(x for r in ok for x in r.get('mitigations', set())))}")
        ungrounded = Counter(x for r in rs for x in r["ungrounded"])
        print(f"runs with ungrounded IDs/links: {sum(bool(r['ungrounded']) for r in rs)}/{len(rs)}"
              + (f"  {dict(ungrounded)}" if ungrounded else ""))
        sent_back = [r.get("regrounds", 0) for r in rs]  # the grounding check caught these before the report went out
        print(f"runs sent back by the grounding check: {sum(map(bool, sent_back))}/{len(rs)} ({sum(sent_back)} resends)")
        print(f"avg searches {sum(r['searches'] for r in rs) / len(rs):.1f}, "
              f"avg tokens {sum(r['tokens'] for r in rs) / len(rs):,.0f}, "
              f"{sum(r['cached'] for r in rs) / max(1, sum(r['tokens'] for r in rs)):.0%} read from cache")
    if failed:
        print(f"\n{len(failed)} run(s) raised; first: {failed[0]!r}")


def tokens(messages: list) -> int:
    return sum((getattr(m, "usage_metadata", None) or {}).get("total_tokens", 0) for m in messages)


def cached(messages: list) -> int:
    """Input tokens read from the prompt cache (billed at a fraction of the input price); already inside tokens()."""
    return sum(((getattr(m, "usage_metadata", None) or {}).get("input_token_details") or {}).get("cache_read") or 0
               for m in messages)


def usage(messages: list) -> Counter:
    """Tokens by billing class. LangChain's input_tokens includes cache reads and writes, so split them out."""
    total = Counter()
    for m in messages:
        u = getattr(m, "usage_metadata", None) or {}
        d = u.get("input_token_details") or {}
        read = d.get("cache_read") or 0
        # writes: per-TTL keys when the API sends them (then "cache_creation" is zeroed), else the generic key
        write = (d.get("ephemeral_5m_input_tokens") or 0) + (d.get("ephemeral_1h_input_tokens") or 0) or d.get("cache_creation") or 0
        total.update(input=u.get("input_tokens", 0) - read - write, cache_read=read, cache_write=write,
                     output=u.get("output_tokens", 0))
    return total


def usd(total: Counter, model: str) -> float | None:
    """Estimated cost of a usage() total, already split by billing class. usage() merges the write TTLs, so
    writes count as 5-minute, the caching middleware's default."""
    from agents_lab.usage import cost_split
    return cost_split(model, total["input"], total["cache_read"], total["cache_write"], total["output"])


def score(alert: int, messages: list, report: str) -> dict:
    """One alert's result: `messages` is the triage conversation, `report` what a reader gets (triage + sweep)."""
    from agent import GROUNDING_NOTE, MITIGATION_ID, REDACTED, grounding

    g = grounding(messages)
    return {
        "alert": alert,
        "cited": cited(report),
        # a redaction means the model ran out of resends with an ungrounded ID: code removed it, the eval still counts it
        "ungrounded": g["unsourced_links"] | g["unretrieved_ids"] | g["unsourced_decisions"] | ({REDACTED} if REDACTED in messages[-1].text else set()),
        "mitigations": set(MITIGATION_ID.findall(messages[-1].text)),  # the triage report's own, not the sweep's
        "flagged": other_activity_ips(report),
        "searches": sum(m.type == "tool" and m.name == "search_mitre_attack" for m in messages),
        "regrounds": sum(m.type == "human" and m.text.startswith(GROUNDING_NOTE) for m in messages),
        "tokens": tokens(messages),
        "cached": cached(messages),
        "usage": usage(messages),
    }


async def one_batch(graph, run: int) -> list:
    """One pipeline run over every case: 1 sweep + a triage branch per alert, in parallel, as in production."""
    import tempfile
    import uuid
    from pathlib import Path

    from langgraph.types import Command
    from memory import Context  # here, not at the top: --selfcheck imports nothing heavy

    blocklist = Path(tempfile.mkdtemp()) / "blocklist.txt"  # empty, so the gate proposes every HIGH IP
    blocklist.touch()
    config = {"tags": ["eval"], "metadata": {"run": run}, "max_concurrency": CONCURRENCY,  # caps parallel branches
              "configurable": {"thread_id": uuid.uuid4().hex}}  # the gate's interrupt needs a thread to resume
    # each batch starts with empty memory, so batches stay independent
    context = Context(tenant=f"eval-{run}", blocklist=str(blocklist))
    state = await graph.ainvoke({"alerts": [alert for _, alert, *_ in CASES]}, config, context=context)
    paused = state.get("__interrupt__")
    proposed = {p["ip"] for p in paused[0].value["proposals"]} if paused else set()
    if paused:  # reject everything, as 04's eval does: score what was proposed, never block
        state = await graph.ainvoke(Command(resume={}), config, context=context)
    triaged = sorted(state["triaged"], key=lambda t: t["index"])
    sweep_stats = {"sweep": run, "ips": {i.ip for i in state["incidents"]}, "incidents": len(state["incidents"]),
                   "proposed": proposed, "wrote": blocklist.read_text() != "",
                   "tokens": tokens(state["sweep_messages"]),
                   "cached": cached(state["sweep_messages"]), "usage": usage(state["sweep_messages"])}
    print(f"  done: batch {run} ({len(state['incidents'])} incidents)")
    return [sweep_stats, *(score(t["index"], t["messages"], r) for t, r in zip(triaged, state["reports"]))]


async def main(runs: int) -> None:
    from langgraph.store.memory import InMemoryStore
    from pipeline import pipeline

    start = time.monotonic()
    from langgraph.checkpoint.memory import InMemorySaver

    # never a Postgres store: real past reports would leak into the scores
    async with pipeline(InMemoryStore(), InMemorySaver()) as graph:
        print(f"{runs} batches of 1 sweep + {len(CASES)} alerts, {CONCURRENCY} branches at a time")
        results = []
        for r in range(runs):  # batches in sequence; parallelism is inside each graph run
            try:
                results += await one_batch(graph, r)
            except Exception as e:  # one failed batch doesn't sink the rest
                print(f"  batch {r} failed: {e!r}")
                results.append(e)
    sweeps = [x for x in results if isinstance(x, dict) and "sweep" in x]
    summarize([x for x in results if x not in sweeps], CASES, runs)
    if sweeps:
        print(f"\n=== correlation sweeps: {len(sweeps)}/{runs}")
        print(f"found {', '.join(sorted(COMPROMISE))}: {sum(COMPROMISE <= s['ips'] for s in sweeps)}/{len(sweeps)}")
        print(f"approval gate proposed exactly {', '.join(sorted(BLOCKS))}: "
              f"{sum(s['proposed'] == BLOCKS for s in sweeps)}/{len(sweeps)}"
              + (f"  got: {dict(Counter(tuple(sorted(s['proposed'])) for s in sweeps))}"
                 if any(s["proposed"] != BLOCKS for s in sweeps) else ""))
        print(f"gate blocked nothing after reject: {sum(not s['wrote'] for s in sweeps)}/{len(sweeps)}")
        print(f"incidents per sweep: {Counter(s['incidents'] for s in sweeps)}; "
              f"IPs seen: {dict(Counter(ip for s in sweeps for ip in s['ips']))}")
        print(f"avg tokens {sum(s['tokens'] for s in sweeps) / len(sweeps):,.0f}, "
              f"{sum(s['cached'] for s in sweeps) / max(1, sum(s['tokens'] for s in sweeps)):.0%} read from cache")
    total = sum((x["usage"] for x in results if isinstance(x, dict)), Counter())
    from agent import MODEL
    estimate = usd(total, MODEL)
    print(f"\n=== usage, whole eval ({MODEL}, {time.monotonic() - start:.0f} s): "
          + ", ".join(f"{k} {total[k]:,}" for k in ("input", "cache_read", "cache_write", "output"))
          + (f", ≈ ${estimate:.4f}" if estimate is not None else ", cost unknown: model not in PRICES"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--selfcheck", action="store_true")
    args = parser.parse_args()
    if args.selfcheck:
        assert cited("report...\n**TECHNIQUES:** T1110.001, T1078") == {"T1110.001", "T1078"}
        assert cited("TECHNIQUES: T1105\n...\n`TECHNIQUES: none`") == set()   # last line wins
        assert cited("no line, only T1110 in prose") is None
        assert families_found({"T1110.001", "T1021.004"}, {"T1110", "T1078"}) == {"T1110"}
        assert families_found({"T11100"}, {"T1110"}) == set()               # prefix needs the dot
        assert unexpected({"T1110.001", "T1021.004", "T1078"}, {"T1110", "T1078"}) == {"T1021.004"}
        idx = {"T1110": [{"id": "M1032"}], "T1110.001": [{"id": "M1051"}], "T1105": [{"id": "M1031"}]}
        assert misfit_mitigations({"M1032", "M1051", "M1031"}, {"T1110.001"}, idx) == {"M1031"}  # parent's count
        assert misfit_mitigations({"M1032"}, set(), idx) == {"M1032"}  # nothing mapped: any mitigation is a misfit
        report = "Saw 203.0.113.99? No.\n**Other activity:** db01 compromise from 198.51.100.7.\nTECHNIQUES: none\nfooter 10.0.4.12"
        assert other_activity_ips(report) == {"198.51.100.7"}   # not the alert IP above, not text after TECHNIQUES
        assert other_activity_ips("no such section, 198.51.100.7") == set()
        fake = [
            {"alert": 0, "cited": {"T1110.001", "T1078", "T1105", "T1548.003"}, "mitigations": {"M1032"}, "ungrounded": set(), "flagged": set(), "searches": 4, "tokens": 9000, "cached": 6000},
            {"alert": 0, "cited": {"T1110.001", "T1021.004"}, "ungrounded": {"T1078"}, "flagged": set(), "searches": 3, "tokens": 8000, "cached": 0},
            {"alert": 1, "cited": set(), "ungrounded": set(), "flagged": {"192.0.2.88"}, "searches": 2, "tokens": 5000, "cached": 2500},
            RuntimeError("rate limited"),
        ]
        summarize(fake, [("ssh", "ssh alert", CASES[0][2], set()), ("benign", "benign alert", set(), COMPROMISE)], runs=2)
        from langchain_core.messages import AIMessage
        m = AIMessage("", usage_metadata={"input_tokens": 900, "output_tokens": 100, "total_tokens": 1000,
                                          "input_token_details": {"cache_read": 700}})
        assert (tokens([m]), cached([m]), cached([AIMessage("x")])) == (1000, 700, 0)
        m.usage_metadata["input_token_details"]["cache_creation"] = 150
        assert usage([m, AIMessage("x")]) == Counter(input=50, cache_read=700, cache_write=150, output=100)
        m.usage_metadata["input_token_details"].update(cache_creation=0, ephemeral_5m_input_tokens=150)   # LangChain's shape
        assert usage([m])["cache_write"] == 150
        # the 2026-12-18 Haiku run: 1,028 uncached + 650,360 read + 167,431 written in, 121,478 out ≈ $0.0883
        haiku = Counter(input=1_028, cache_read=650_360, cache_write=167_431, output=121_478)
        assert abs(usd(haiku, "claude-haiku-5-5") - 0.08826) < 1e-4, usd(haiku, "claude-haiku-5-5")
        assert usd(haiku, "not-a-model") is None
        print("\nok")
    else:
        asyncio.run(main(args.runs))
