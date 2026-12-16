"""Multi-run eval for the Week 5 RAG agent: run each alert N times and measure how stable its ATT&CK mapping is.

One run is an anecdote; the same prompt can cite different techniques run to run. This counts, per alert:
how often each technique is cited, how often each expected technique family is found, citations outside it,
grounding failures, and the average number of searches and tokens.

Usage: uv run python 05-multi-agent/eval.py [--runs N]     (default 5; each run = 1 correlation sweep + every case)
       uv run python 05-multi-agent/eval.py --selfcheck    (scoring logic only, no model calls)
"""
import argparse
import asyncio
import re
from collections import Counter

# (name, alert, technique families a good report should cite, IPs it must flag under "Other activity").
# T1110.001 counts for T1110; an empty expected set means "map nothing". Every alert must be answerable from
# 03-MCP/data/sample.log. Expected sets and flag rules are judgment calls, not ground truth: edit them freely.
# Flag rule: the log's one confirmed compromise (db01, from 198.51.100.7) must be flagged in every report
# that isn't about it, so a real incident never goes unmentioned.
COMPROMISE = {"198.51.100.7"}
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
CONCURRENCY = 3  # agent runs in flight at once; raise it if your API rate limits allow


def cited(report: str) -> set[str] | None:
    """Technique IDs on the report's last TECHNIQUES: line, or None if the line is missing."""
    lines = CITED_LINE.findall(report)
    return set(TECHNIQUE_ID.findall(lines[-1])) if lines else None


def other_activity_ips(report: str) -> set[str]:
    """IPs named after the last "Other activity" heading, up to the TECHNIQUES: line; empty if there is no section."""
    head, found, section = report.rpartition("Other activity")
    return set(IPV4.findall(CITED_LINE.split(section)[0])) if found else set()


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
        ungrounded = Counter(x for r in rs for x in r["ungrounded"])
        print(f"runs with ungrounded IDs/links: {sum(bool(r['ungrounded']) for r in rs)}/{len(rs)}"
              + (f"  {dict(ungrounded)}" if ungrounded else ""))
        print(f"avg searches {sum(r['searches'] for r in rs) / len(rs):.1f}, "
              f"avg tokens {sum(r['tokens'] for r in rs) / len(rs):,.0f}")
    if failed:
        print(f"\n{len(failed)} run(s) raised; first: {failed[0]!r}")


def tokens(messages: list) -> int:
    return sum((getattr(m, "usage_metadata", None) or {}).get("total_tokens", 0) for m in messages)


async def one_run(agent, alert_text: str, alert: int, run: int, incidents: list, sem: asyncio.Semaphore) -> dict:
    from agent import grounding
    from correlate import with_other_activity

    async with sem:
        result = await agent.ainvoke(
            {"messages": [{"role": "user", "content": alert_text}]},
            config={"tags": ["eval"], "metadata": {"alert": alert, "run": run}},  # filter these in LangSmith
        )
    messages = result["messages"]
    g = grounding(messages)
    report = with_other_activity(messages[-1].text, incidents)  # what a reader gets: triage + this batch's sweep
    print(f"  done: alert {alert} run {run}")
    return {
        "alert": alert,
        "cited": cited(report),
        "ungrounded": g["unsourced_links"] | g["unretrieved_ids"],
        "flagged": other_activity_ips(report),
        "searches": sum(m.type == "tool" and m.name == "search_mitre_attack" for m in messages),
        "tokens": tokens(messages),
    }


async def one_batch(agent, correlator, run: int, sem: asyncio.Semaphore) -> list:
    """One sweep, then every case against it: how the pipeline runs in production for a batch of alerts."""
    from correlate import run_sweep

    async with sem:
        result = await run_sweep(correlator, config={"tags": ["eval", "sweep"], "metadata": {"run": run}})
    incidents = result["structured_response"].incidents
    sweep_stats = {"sweep": run, "ips": {i.ip for i in incidents}, "incidents": len(incidents), "tokens": tokens(result["messages"])}
    print(f"  done: sweep {run} ({len(incidents)} incidents)")
    cases = [one_run(agent, alert, a, run, incidents, sem) for a, (_, alert, *_) in enumerate(CASES)]
    return [sweep_stats, *await asyncio.gather(*cases, return_exceptions=True)]


async def main(runs: int) -> None:
    from langchain_mcp_adapters.client import MultiServerMCPClient
    from langchain_mcp_adapters.tools import load_mcp_tools

    from agent import MCP_SERVERS, MODEL, build_agent
    from correlate import build_correlator
    from attack import load_attack_store
    from tools import make_attack_tool

    attack_tool = make_attack_tool(load_attack_store())
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        tools = [*await load_mcp_tools(session), attack_tool]
        agent, correlator = build_agent(tools), build_correlator(MODEL, tools)
        sem = asyncio.Semaphore(CONCURRENCY)
        print(f"{runs} batches of 1 sweep + {len(CASES)} alerts, {CONCURRENCY} model runs at a time")
        batches = await asyncio.gather(*(one_batch(agent, correlator, r, sem) for r in range(runs)), return_exceptions=True)
    results = [x for b in batches for x in (b if isinstance(b, list) else [b])]  # a failed sweep counts as one failure
    sweeps = [x for x in results if isinstance(x, dict) and "sweep" in x]
    summarize([x for x in results if x not in sweeps], CASES, runs)
    if sweeps:
        print(f"\n=== correlation sweeps: {len(sweeps)}/{runs}")
        print(f"found {', '.join(sorted(COMPROMISE))}: {sum(COMPROMISE <= s['ips'] for s in sweeps)}/{len(sweeps)}")
        print(f"incidents per sweep: {Counter(s['incidents'] for s in sweeps)}; "
              f"IPs seen: {dict(Counter(ip for s in sweeps for ip in s['ips']))}")
        print(f"avg tokens {sum(s['tokens'] for s in sweeps) / len(sweeps):,.0f}")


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
        report = "Saw 203.0.113.99? No.\n**Other activity:** db01 compromise from 198.51.100.7.\nTECHNIQUES: none\nfooter 10.0.4.12"
        assert other_activity_ips(report) == {"198.51.100.7"}   # not the alert IP above, not text after TECHNIQUES
        assert other_activity_ips("no such section, 198.51.100.7") == set()
        fake = [
            {"alert": 0, "cited": {"T1110.001", "T1078", "T1105", "T1548.003"}, "ungrounded": set(), "flagged": set(), "searches": 4, "tokens": 9000},
            {"alert": 0, "cited": {"T1110.001", "T1021.004"}, "ungrounded": {"T1078"}, "flagged": set(), "searches": 3, "tokens": 8000},
            {"alert": 1, "cited": set(), "ungrounded": set(), "flagged": {"192.0.2.88"}, "searches": 2, "tokens": 5000},
            RuntimeError("rate limited"),
        ]
        summarize(fake, [("ssh", "ssh alert", CASES[0][2], set()), ("benign", "benign alert", set(), COMPROMISE)], runs=2)
        print("\nok")
    else:
        asyncio.run(main(args.runs))
