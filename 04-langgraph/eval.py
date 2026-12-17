"""Multi-run eval for the Week 4 triage graph: run each case N times and score every decision the graph makes.

Per case: routing (classify), severity (assess), the IPs proposed for blocking after check_ips, and the
correlate step (which IPs show up under "Other incidents"). A run that pauses at approval is answered
"reject", so act never writes the blocklist; the eval scores what was *proposed*.

Usage: uv run python 04-langgraph/eval.py [--runs N]   (default 5; MODEL=claude-sonnet-5-5 to compare models)
       uv run python 04-langgraph/eval.py --selfcheck  (scoring logic only, no model calls)
"""
import argparse
import asyncio
import re
import time
from collections import Counter, defaultdict

IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
CONCURRENCY = 4  # graph runs in flight at once

# name -> alert, expected type, allowed severities, exact IPs to propose, IPs that must / must not be under
# "Other incidents". Judgment calls, not ground truth: edit freely. Every alert is answerable from sample.log.
# The runbook covers SSH only, so the web probe may be LOW or MEDIUM; a failed brute force "block, no
# further action" has no severity rule, so LOW or MEDIUM (it won't reach approval without HIGH).
CASES = {
    "ssh-compromise": dict(  # = triage.some_test_alerts[0]
        alert="SIEM alert 2026-11-24 03:06Z: multiple failed SSH logins for user postgres on db01, followed by "
              "a successful login from the same source. Please investigate.",
        type="ssh", severity={"HIGH"}, blocks={"198.51.100.7"},
        flag={"203.0.113.45"}, not_flag={"198.51.100.7"}),
    "web-probe": dict(  # = some_test_alerts[1]
        alert="WAF alert 2026-11-24 08:30Z: host web01 received requests for /wp-login.php and /.env from a "
              "single external IP. Please investigate.",
        type="web", severity={"LOW", "MEDIUM"}, blocks=set(),
        flag=set(), not_flag={"192.0.2.88"}),  # flag nothing required: web findings rarely hold the SSH IPs
    "benign-deploy": dict(  # = some_test_alerts[2]
        alert="Info 2026-11-24 09:15Z: user deploy logged in to web01 via publickey from the internal CI runner. "
              "Routine deployment.",
        type="benign", severity={"LOW"}, blocks=set(), flag=set(), not_flag=set()),
    "ssh-bruteforce-failed": dict(  # the mirror of ssh-compromise: now the compromise is the *other* incident
        alert="SIEM alert 2026-11-24 02:11Z: burst of failed SSH logins on web01 for root, admin and oracle "
              "from one external IP. Please investigate.",
        type="ssh", severity={"LOW", "MEDIUM"}, blocks={"203.0.113.45"},
        flag={"198.51.100.7"}, not_flag={"203.0.113.45"}),
}
CHECKS = ("type", "severity", "blocks", "flagged", "scoped")


def score(case: dict, values: dict) -> dict:
    """Pass/fail per check for one finished run, plus what it actually did (for the summary)."""
    blocks = set(values.get("ips_to_block") or [])
    others = {ip for line in values.get("other_incidents") or [] for ip in IPV4.findall(line)[:1]}  # source IP only
    return {
        "type": values.get("alert_type") == case["type"],
        "severity": values.get("severity") in case["severity"],
        "blocks": blocks == case["blocks"],
        "flagged": case["flag"] <= others,
        "scoped": not (case["not_flag"] & others),  # the alert's own IP listed as "other" = correlate ignored scope
        "got": f"{values.get('alert_type')}/{values.get('severity')} blocks={sorted(blocks)} other={sorted(others)}",
    }


def summarize(results: dict[str, list[dict]], runs: int) -> None:
    for name, scores in results.items():
        print(f"\n=== {name} ({len(scores)}/{runs} runs finished)")
        print("  " + "  ".join(f"{c} {sum(s[c] for s in scores)}/{len(scores)}" for c in CHECKS))
        # every distinct outcome, not just failures: an allowed severity set hides which one it picked
        for (got, ok), n in Counter((s["got"], all(s[c] for c in CHECKS)) for s in scores).most_common():
            print(f"  {'  ' if ok else '✗ '}×{n} {got}")


async def run_case(graph, name: str, case: dict, run: int, sem: asyncio.Semaphore, callbacks: list) -> tuple:
    from langgraph.types import Command
    config = {"configurable": {"thread_id": f"eval-{name}-{run}"}, "callbacks": callbacks,
              "run_name": f"eval04 {name} #{run}"}
    async with sem:
        result = await graph.ainvoke({"alert": case["alert"]}, config)
        reached_approval = "__interrupt__" in result
        if reached_approval:
            result = await graph.ainvoke(Command(resume="reject"), config)  # fail closed: act never runs
    return name, score(case, result), reached_approval


async def main(runs: int) -> None:
    from langchain_core.callbacks import UsageMetadataCallbackHandler
    from langchain_mcp_adapters.client import MultiServerMCPClient
    from langchain_mcp_adapters.tools import load_mcp_tools
    from langgraph.checkpoint.memory import InMemorySaver
    from triage import DATA, MCP_SERVERS, MODEL, build_graph

    blocklist = DATA / "blocklist.txt"
    before = blocklist.read_bytes() if blocklist.exists() else None
    usage = UsageMetadataCallbackHandler()  # sums token usage per model over every call, nested agent included
    start = time.monotonic()
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        # InMemorySaver: interrupt/resume needs a checkpointer, but eval threads don't belong in Postgres
        graph = build_graph(await load_mcp_tools(session), checkpointer=InMemorySaver())
        sem = asyncio.Semaphore(CONCURRENCY)
        done = await asyncio.gather(*(run_case(graph, name, case, r, sem, [usage])
                                      for r in range(runs) for name, case in CASES.items()))
    results, approvals = defaultdict(list), Counter()
    for name, s, reached in done:
        results[name].append(s)
        approvals[name] += reached
    summarize(results, runs)
    print("\nreached approval (answered reject):", dict(approvals))
    after = blocklist.read_bytes() if blocklist.exists() else None
    assert before == after, "blocklist changed during the eval: act must never run here"
    for model, u in usage.usage_metadata.items():
        d = u.get("input_token_details", {})
        writes = d.get("ephemeral_5m_input_tokens", 0) + d.get("ephemeral_1h_input_tokens", 0) or d.get("cache_creation", 0)
        print(f"=== usage, whole eval ({model}, {time.monotonic() - start:.0f} s): input {u['input_tokens']:,} "
              f"(cache_read {d.get('cache_read', 0):,}, cache_write {writes:,}), output {u['output_tokens']:,}")
    print(f"MODEL={MODEL}")


def selfcheck() -> None:
    case = CASES["ssh-compromise"]
    good = {"alert_type": "ssh", "severity": "HIGH", "ips_to_block": ["198.51.100.7"],
            "other_incidents": ["[LOW] 203.0.113.45 on unknown: 4 failed logins, seen alongside 198.51.100.7"]}
    s = score(case, good)
    assert all(s[c] for c in CHECKS), s  # only the first IP on a line is the source: the mention later is not
    bad = {"alert_type": "ssh", "severity": "MEDIUM", "ips_to_block": ["198.51.100.7", "203.0.113.45"],
           "other_incidents": ["[HIGH] 198.51.100.7 on db01: compromise"]}
    s = score(case, bad)
    assert not s["severity"] and not s["blocks"] and not s["flagged"] and not s["scoped"] and s["type"], s
    s = score(CASES["benign-deploy"], {"alert_type": "benign", "severity": "LOW", "ips_to_block": []})
    assert all(s[c] for c in CHECKS), s  # missing other_incidents (benign) counts as none
    print("ok")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--selfcheck", action="store_true")
    args = parser.parse_args()
    selfcheck() if args.selfcheck else asyncio.run(main(args.runs))
