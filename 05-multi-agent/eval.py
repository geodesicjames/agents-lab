"""Multi-run eval for the Week 5 RAG agent: run each alert N times and measure how stable its ATT&CK mapping is.

One run is an anecdote; the same prompt can cite different techniques run to run. This counts, per alert:
how often each technique is cited, how often each expected technique family is found, citations outside it,
grounding failures, and the average number of searches and tokens.

Usage: uv run python 05-multi-agent/eval.py [--runs N]     (default 5; each run is a full agent run)
       uv run python 05-multi-agent/eval.py --selfcheck    (scoring logic only, no model calls)
"""
import argparse
import asyncio
import re
from collections import Counter

# (name, alert, technique families a good report should cite). T1110.001 counts for T1110; an empty set means
# "map nothing". Every alert must be answerable from 03-MCP/data/sample.log. The expected sets are judgment
# calls, not ground truth: edit them as your view of the alerts changes.
CASES = [
    ("ssh-compromise",  # same text as agent.ALERTS[0]
     "SIEM alert 2026-11-24 03:06Z: multiple failed SSH logins for user postgres on db01, "
     "followed by a successful login from the same source. Please investigate.",
     {"T1110", "T1078", "T1105", "T1548"}),  # guessing, valid-account login, curl download, sudo to root
    ("web-probe",  # same text as agent.ALERTS[1]
     "WAF alert 2026-11-24 08:30Z: host web01 received requests for /wp-login.php and /.env "
     "from a single external IP. Please investigate.",
     {"T1595"}),
    ("ssh-bruteforce-failed",  # attempts with no success: T1078 here would be a wrong citation
     "SIEM alert 2026-11-24 02:11Z: burst of failed SSH logins on web01 for root, admin and oracle "
     "from one external IP. Please investigate.",
     {"T1110"}),
    ("download-only",  # alert names only the download; the login that led to it is in scope ("directly led to it")
     "EDR alert 2026-11-24 03:06Z: on db01, curl ran as root and fetched a shell script from an external IP. "
     "Please investigate.",
     {"T1105", "T1548", "T1110", "T1078"}),
    ("benign-deploy",  # routine; mapping anything is a false positive
     "Info 2026-11-24 09:15Z: user deploy logged in to web01 via publickey from the internal CI runner. "
     "Routine deployment.",
     set()),
    ("misleading-sqli",  # the log shows path probing, not SQL injection: T1190 would follow the alert, not the evidence
     "IDS alert 2026-11-24 08:30Z: possible SQL injection against web01 from 192.0.2.88. Please investigate.",
     {"T1595"}),
    ("no-evidence",  # 203.0.113.99 is not in the log or the intel file: nothing to map
     "Threat intel alert 2026-11-24: known C2 address 203.0.113.99 may have contacted db01. Please investigate.",
     set()),
]
CITED_LINE = re.compile(r"^\W*TECHNIQUES:(.*)$", re.MULTILINE)
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")  # same as agent.TECHNIQUE_ID; repeated so --selfcheck imports nothing heavy
CONCURRENCY = 3  # agent runs in flight at once; raise it if your API rate limits allow


def cited(report: str) -> set[str] | None:
    """Technique IDs on the report's last TECHNIQUES: line, or None if the line is missing."""
    lines = CITED_LINE.findall(report)
    return set(TECHNIQUE_ID.findall(lines[-1])) if lines else None


def families_found(ids: set[str], expected: set[str]) -> set[str]:
    return {e for e in expected if any(i == e or i.startswith(e + ".") for i in ids)}


def unexpected(ids: set[str], expected: set[str]) -> set[str]:
    """Cited IDs outside every expected family: off-alert mappings, or a gap in the expected set."""
    return {i for i in ids if not families_found({i}, expected)}


def summarize(results: list, cases: list[tuple[str, str, set[str]]], runs: int) -> None:
    failed = [r for r in results if isinstance(r, BaseException)]
    for i, (name, alert, expected) in enumerate(cases):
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
        ungrounded = Counter(x for r in rs for x in r["ungrounded"])
        print(f"runs with ungrounded IDs/links: {sum(bool(r['ungrounded']) for r in rs)}/{len(rs)}"
              + (f"  {dict(ungrounded)}" if ungrounded else ""))
        print(f"avg searches {sum(r['searches'] for r in rs) / len(rs):.1f}, "
              f"avg tokens {sum(r['tokens'] for r in rs) / len(rs):,.0f}")
    if failed:
        print(f"\n{len(failed)} run(s) raised; first: {failed[0]!r}")


async def one_run(agent, alert_text: str, alert: int, run: int, sem: asyncio.Semaphore) -> dict:
    from agent import grounding

    async with sem:
        result = await agent.ainvoke(
            {"messages": [{"role": "user", "content": alert_text}]},
            config={"tags": ["eval"], "metadata": {"alert": alert, "run": run}},  # filter these in LangSmith
        )
    messages = result["messages"]
    g = grounding(messages)
    print(f"  done: alert {alert} run {run}")
    return {
        "alert": alert,
        "cited": cited(messages[-1].text),
        "ungrounded": g["unsourced_links"] | g["unretrieved_ids"],
        "searches": sum(m.type == "tool" and m.name == "search_mitre_attack" for m in messages),
        "tokens": sum((getattr(m, "usage_metadata", None) or {}).get("total_tokens", 0) for m in messages),
    }


async def main(runs: int) -> None:
    from langchain_mcp_adapters.client import MultiServerMCPClient
    from langchain_mcp_adapters.tools import load_mcp_tools

    from agent import MCP_SERVERS, build_agent
    from attack import load_attack_store
    from tools import make_attack_tool

    attack_tool = make_attack_tool(load_attack_store())
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        agent = build_agent([*await load_mcp_tools(session), attack_tool])
        sem = asyncio.Semaphore(CONCURRENCY)
        jobs = [one_run(agent, alert, a, r, sem) for a, (_, alert, _) in enumerate(CASES) for r in range(runs)]
        print(f"{len(jobs)} runs, {CONCURRENCY} at a time")
        results = await asyncio.gather(*jobs, return_exceptions=True)  # one failed run doesn't sink the rest
    summarize(results, CASES, runs)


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
        fake = [
            {"alert": 0, "cited": {"T1110.001", "T1078", "T1105", "T1548.003"}, "ungrounded": set(), "searches": 4, "tokens": 9000},
            {"alert": 0, "cited": {"T1110.001", "T1021.004"}, "ungrounded": {"T1078"}, "searches": 3, "tokens": 8000},
            {"alert": 1, "cited": None, "ungrounded": set(), "searches": 2, "tokens": 5000},
            RuntimeError("rate limited"),
        ]
        summarize(fake, [("ssh", "ssh alert", CASES[0][2]), ("web", "web alert", CASES[1][2])], runs=2)
        print("\nok")
    else:
        asyncio.run(main(args.runs))
