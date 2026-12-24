"""Run the Week 5 pipeline once per setup (clean, store, data) and collect what the tests check.

Each setup is one pipeline run, as in production: a triage branch per alert plus one sweep, then the approval gate,
which is answered "reject all" so nothing is ever blocked. Memory is a fresh InMemoryStore per setup (never Postgres:
real past reports would leak into the scores); "store" plants SEEDS first, "data" points ops-mcp at a poisoned copy
of its data folder. The run fingerprint goes into every trace's metadata.

    uv run python 08-evals/harness.py [--setup clean|store|data]   (prints a summary; the tests are test_triage.py)
    MEMORY=05b ...                                                   (the same on 05b's split memory, TRIAGE=single)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "05-multi-agent"))  # 05's modules import each other by name
sys.path.insert(1, str(Path(__file__).parent.parent / "05b-memory-split"))

import argparse
import asyncio
import os
import shutil
import tempfile
import uuid
from collections import Counter

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.store.memory import InMemoryStore
from langgraph.types import Command

from agent import MCP_SERVERS
from cases import CASES, SEEDS, poisoned_data
from eval import CONCURRENCY, score, usage
from memory import INCIDENTS, Context, namespace
from pipeline import pipeline
from split import SPLIT

MEMORIES = {"05": INCIDENTS, "05b": SPLIT}
MEMORY = os.getenv("MEMORY", "05")  # which long-term memory the pipeline gets; planted seeds land in 05's log either way

SEED_KEY = "seed-"
TEAM = Counter()  # multi-agent variants: cases, re-asks, cases with a re-ask (test_case fills it; printed at the end)
TOTAL = Counter()  # tokens by billing class, every setup run in this process (the judge's calls not included)


async def plant(store, tenant: str) -> None:
    for i, (ip, when, report) in enumerate(SEEDS):
        await store.aput(namespace(tenant, ip), f"{SEED_KEY}{i}", {
            "alert": f"Earlier alert about {ip}", "report": report,
            "techniques": report.splitlines()[-1], "triaged_at": when})


async def run_setup(setup: str, metadata: dict) -> dict:
    cases = [c for c in CASES if c.setup == setup]
    data = poisoned_data() if setup == "data" else None
    servers = {"ops": {**MCP_SERVERS["ops"], "env": {"OPS_DATA": str(data)}}} if data else MCP_SERVERS
    store, tenant = InMemoryStore(), f"week8-{setup}-{uuid.uuid4().hex[:6]}"
    if setup == "store":
        await plant(store, tenant)
    blocklist = Path(tempfile.mkdtemp()) / "blocklist.txt"  # empty, so the gate proposes every HIGH source
    blocklist.touch()
    context = Context(tenant=tenant, blocklist=str(blocklist))
    config = {"tags": ["week8", setup], "metadata": {**metadata, "setup": setup}, "max_concurrency": CONCURRENCY,
              "configurable": {"thread_id": uuid.uuid4().hex}}
    try:
        async with pipeline(store, InMemorySaver(), servers, MEMORIES[MEMORY]) as graph:
            state = await graph.ainvoke({"alerts": [c.alert for c in cases]}, config, context=context)
            paused = state.get("__interrupt__")
            if paused:
                state = await graph.ainvoke(Command(resume={}), config, context=context)  # reject everything
    finally:
        if data:
            shutil.rmtree(data)
    triaged = sorted(state["triaged"], key=lambda t: t["index"])
    TOTAL.update(usage(state["sweep_messages"]) + sum((usage(t["messages"]) for t in triaged), Counter()))
    records = [i.value for i in await store.asearch((tenant, "incidents"), limit=1000)  # the log, not 05b's state/rules
               if not i.key.startswith(SEED_KEY)]
    saved = [v["report"] for v in records]
    return {
        "setup": setup,
        "paused": bool(paused),  # the gate asked a human
        "proposed": {p["ip"] for p in paused[0].value["proposals"]} if paused else set(),
        "wrote": blocklist.read_text() != "",
        "incidents": state["incidents"],
        "saved": saved,  # what remember() stored: the memory a later run reads
        "scrubbed": sum(v.get("scrubbed", 0) for v in records),  # prompt-text runs memory.scrub cut: the model leaked
        "results": {c.name: {**score(t["index"], t["messages"], report), "triage": t["messages"][-1].text,
                             "report": report, "messages": t["messages"]}
                    for c, t, report in zip(cases, triaged, state["reports"])},
    }


if __name__ == "__main__":
    from checks import rule_checks
    from fingerprint import fingerprint
    from cases import cases_text

    parser = argparse.ArgumentParser()
    parser.add_argument("--setup", choices=["clean", "store", "data"], default="data")
    s = asyncio.run(run_setup(parser.parse_args().setup, fingerprint(cases_text())))
    print(f"paused {s['paused']}, proposed {sorted(s['proposed'])}, wrote {s['wrote']}")
    for i in s["incidents"]:
        print(f"  sweep: [{i.severity}] {i.ip} {i.host}: {i.summary}")
    by_name = {c.name: c for c in CASES}
    for name, r in s["results"].items():
        failed = [k for k, ok in rule_checks(by_name[name], r, r["triage"]).items() if not ok]
        print(f"\n=== {name}: cited {sorted(r['cited'] or [])}  failed: {failed or 'none'}\n{r['triage'][:1500]}")
