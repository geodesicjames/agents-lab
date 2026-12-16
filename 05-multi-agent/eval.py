"""Multi-run eval for the Week 5 RAG agent: run each alert N times and measure how stable its ATT&CK mapping is.

One run is an anecdote; the same prompt can cite different techniques run to run. This counts, per alert:
how often each technique is cited, how often each expected technique family is found, grounding failures,
and the average number of searches and tokens.

Usage: uv run python 05-multi-agent/eval.py [--runs N]     (default 5; each run is a full agent run)
       uv run python 05-multi-agent/eval.py --selfcheck    (scoring logic only, no model calls)
"""
import argparse
import asyncio
import re
from collections import Counter

# Technique families a good report should cite, per alert in agent.ALERTS (T1110.001 counts for T1110).
# These are judgment calls, not ground truth: edit them as your view of the alerts changes.
EXPECTED = [
    {"T1110", "T1078", "T1105", "T1548"},  # SSH: password guessing, valid-account login, curl download, sudo to root
    {"T1595"},                              # web: active scanning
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
    """Cited IDs outside every expected family: off-alert mappings, or a gap in EXPECTED."""
    return {i for i in ids if not families_found({i}, expected)}


def summarize(results: list, alerts: list[str], runs: int) -> None:
    failed = [r for r in results if isinstance(r, BaseException)]
    for i, alert in enumerate(alerts):
        rs = [r for r in results if not isinstance(r, BaseException) and r["alert"] == i]
        ok = [r for r in rs if r["cited"] is not None]
        print(f"\n=== {alert[:70]}…")
        print(f"finished {len(rs)}/{runs}; with a TECHNIQUES line {len(ok)}/{len(rs)}")
        if not ok:
            continue
        n = len(ok)
        print("cited:")
        for tid, c in Counter(t for r in ok for t in r["cited"]).most_common():
            print(f"  {c}/{n}  {tid:<10}{'  expected' if families_found({tid}, EXPECTED[i]) else ''}")
        print("expected families found:")
        for fam in sorted(EXPECTED[i]):
            print(f"  {sum(fam in families_found(r['cited'], EXPECTED[i]) for r in ok)}/{n}  {fam}")
        print(f"all expected found: {sum(families_found(r['cited'], EXPECTED[i]) == EXPECTED[i] for r in ok)}/{n}")
        extra = Counter(t for r in ok for t in unexpected(r["cited"], EXPECTED[i]))
        print(f"runs citing outside expected: {sum(bool(unexpected(r['cited'], EXPECTED[i])) for r in ok)}/{n}"
              + (f"  {dict(extra)}" if extra else ""))
        ungrounded = Counter(x for r in rs for x in r["ungrounded"])
        print(f"runs with ungrounded IDs/links: {sum(bool(r['ungrounded']) for r in rs)}/{len(rs)}"
              + (f"  {dict(ungrounded)}" if ungrounded else ""))
        print(f"avg searches {sum(r['searches'] for r in rs) / len(rs):.1f}, "
              f"avg tokens {sum(r['tokens'] for r in rs) / len(rs):,.0f}")
    if failed:
        print(f"\n{len(failed)} run(s) raised; first: {failed[0]!r}")


async def one_run(agent, alerts: list[str], alert: int, run: int, sem: asyncio.Semaphore) -> dict:
    from agent import grounding

    async with sem:
        result = await agent.ainvoke(
            {"messages": [{"role": "user", "content": alerts[alert]}]},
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

    from agent import ALERTS, MCP_SERVERS, build_agent
    from attack import load_attack_store
    from tools import make_attack_tool

    assert len(EXPECTED) == len(ALERTS), "EXPECTED needs one entry per alert"
    attack_tool = make_attack_tool(load_attack_store())
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        agent = build_agent([*await load_mcp_tools(session), attack_tool])
        sem = asyncio.Semaphore(CONCURRENCY)
        jobs = [one_run(agent, ALERTS, a, r, sem) for a in range(len(ALERTS)) for r in range(runs)]
        print(f"{len(jobs)} runs, {CONCURRENCY} at a time")
        results = await asyncio.gather(*jobs, return_exceptions=True)  # one failed run doesn't sink the rest
    summarize(results, ALERTS, runs)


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
        summarize(fake, ["ssh alert", "web alert"], runs=2)
        print("\nok")
    else:
        asyncio.run(main(args.runs))
