"""Week 5 pipeline as a LangGraph graph: one batch of alerts → a triage branch per alert + one sweep, in parallel → merge.

    START ─┬─ Send("triage", alert 0) ─┐
           ├─ Send("triage", alert 1) ─┤
           ├─ …                        ├─→ merge → remember → END
           └─ sweep (once per batch) ──┘

remember saves each triage report to the store (memory.py); the next run's triage agents can look it up by IP.

Run:    uv run python 05-multi-agent/pipeline.py      (the two demo alerts in agent.ALERTS; memory in Postgres,
        so a second run sees the first run's reports)
Studio: uv run langgraph dev  → graph "soc_pipeline", input {"alerts": ["<alert text>", ...]} (Studio's own store)
"""
import asyncio
import operator
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, TypedDict

sys.path.insert(0, str(Path(__file__).parent))  # `langgraph dev` loads this file by path; sibling imports need it

from langchain_mcp_adapters.client import MultiServerMCPClient  # noqa: E402
from langchain_mcp_adapters.tools import load_mcp_tools  # noqa: E402
from langgraph.graph import END, START, StateGraph  # noqa: E402
from langgraph.runtime import Runtime  # noqa: E402
from langgraph.store.base import BaseStore  # noqa: E402
from langgraph.types import RetryPolicy, Send  # noqa: E402

from agent import ALERTS, MCP_SERVERS, MODEL, build_agent, grounding  # noqa: E402
from attack import load_attack_store  # noqa: E402
from correlate import Incident, build_correlator, run_sweep, with_other_activity  # noqa: E402
from memory import Context, alert_ips, postgres_store, remember, search_past_incidents, tenant_of  # noqa: E402
from supervisor import build_supervisor, transcript  # noqa: E402

TRIAGE = os.getenv("TRIAGE", "single")  # "supervisor": researcher + writer under a supervisor (supervisor.py)
from tools import make_attack_tool  # noqa: E402


class TriageInput(TypedDict):  # what each Send carries: one alert, not the whole batch
    index: int
    alert: str


class Triaged(TriageInput):
    messages: list  # the triage agent's whole conversation: grounding and the eval need its tool results


class BatchState(TypedDict):
    alerts: list[str]
    triaged: Annotated[list[Triaged], operator.add]  # reducer: each parallel branch appends its own entry
    incidents: list[Incident]
    sweep_messages: list
    reports: list[str]  # final reports, in alert order


def build_pipeline(tools, store: BaseStore | None = None):
    # the triage agent gets the memory tool; the sweep doesn't need history
    agent = build_supervisor(tools) if TRIAGE == "supervisor" else build_agent([*tools, search_past_incidents])
    correlator = build_correlator(MODEL, tools)

    def fan_out(state: BatchState) -> list:
        # one sweep for the batch, plus one triage branch per alert, all in the same superstep
        return ["sweep", *(Send("triage", {"index": i, "alert": a}) for i, a in enumerate(state["alerts"]))]

    async def triage(item: TriageInput) -> dict:
        result = await agent.ainvoke({"messages": [{"role": "user", "content": item["alert"]}]},
                                     config={"metadata": {"alert": item["index"]}})  # filter one alert in LangSmith
        return {"triaged": [{**item, "messages": transcript(result)}]}  # supervisor: subagents' messages too

    async def sweep(state: BatchState) -> dict:
        result = await run_sweep(correlator)
        return {"incidents": result["structured_response"].incidents, "sweep_messages": result["messages"]}

    def merge(state: BatchState) -> dict:
        ordered = sorted(state["triaged"], key=lambda t: t["index"])  # branches finish in any order
        return {"reports": [with_other_activity(t["messages"][-1].text, state["incidents"]) for t in ordered]}

    async def remember_reports(state: BatchState, runtime: Runtime[Context]) -> dict:
        # code saves every report, not the agent: memory can't depend on the model remembering to call a tool.
        # The triage report only: the "Other activity" appendix would add the db01 compromise to every alert's record
        if runtime.store is not None:
            for t in state["triaged"]:
                await remember(runtime.store, tenant_of(runtime), t["alert"], t["messages"][-1].text,
                               alert_ips(t["alert"], t["messages"]))
        return {}

    builder = StateGraph(BatchState, context_schema=Context)
    # one branch failing (e.g. a rate limit) would fail the whole batch, so model-calling nodes retry first
    builder.add_node("triage", triage, retry_policy=RetryPolicy(max_attempts=3))
    builder.add_node("sweep", sweep, retry_policy=RetryPolicy(max_attempts=3))
    builder.add_node("merge", merge)
    builder.add_node("remember", remember_reports)
    builder.add_conditional_edges(START, fan_out, ["triage", "sweep"])
    # every triage branch and the sweep run in the same superstep, so merge runs once, after all of them
    builder.add_edge("triage", "merge")
    builder.add_edge("sweep", "merge")
    builder.add_edge("merge", "remember")
    builder.add_edge("remember", END)
    # nested agents inherit this store and the run's context, so search_past_incidents reads the same memory
    return builder.compile(store=store)


@asynccontextmanager
async def pipeline(store: BaseStore | None = None):
    """The compiled graph with its MCP session open; also the `langgraph dev` factory (store=None: Studio's store)."""
    # file reads + model load block; off the event loop (langgraph dev rejects blocking calls, and the loop stays free)
    attack_tool = await asyncio.to_thread(lambda: make_attack_tool(load_attack_store()))
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        yield build_pipeline([*await load_mcp_tools(session), attack_tool], store)


async def main(alerts: list[str] = ALERTS) -> None:
    async with postgres_store() as store, pipeline(store) as graph:
        state = None
        async for mode, chunk in graph.astream({"alerts": alerts}, stream_mode=["updates", "values"],
                                               context=Context()):
            if mode == "values":
                state = chunk
                continue
            for node, update in chunk.items():
                if node == "triage":
                    print(f"  ✓ triage: alert {update['triaged'][0]['index']}")
                elif node == "sweep":
                    print(f"  ✓ sweep: {len(update['incidents'])} incidents")
                else:
                    print(f"  ✓ {node}")
    for t, report in zip(sorted(state["triaged"], key=lambda t: t["index"]), state["reports"]):
        check = grounding(t["messages"])
        print(f"\n=== {t['alert'][:70]}…\n{report}")
        print(f"\n[grounding] unsourced links: {sorted(check['unsourced_links']) or 'none'}")
        print(f"[grounding] IDs never retrieved: {sorted(check['unretrieved_ids']) or 'none'}")


if __name__ == "__main__":
    asyncio.run(main())
