"""Week 5 pipeline as a LangGraph graph: one batch of alerts → a triage branch per alert + one sweep, in parallel → merge.

    START ─┬─ Send("triage", alert 0) ─┐
           ├─ Send("triage", alert 1) ─┤
           ├─ …                        ├─→ merge → remember → approve ─→ act → END
           └─ sweep (once per batch) ──┘                     └──────────→ END

remember saves each triage report to the store (memory.py); the next run's triage agents can look it up by IP.
approve proposes blocks for HIGH incidents and pauses (interrupt) for a human; act blocks the approved IPs (gate.py).
If the sweep or a triage agent stops at its model-call cap, the batch goes on: that alert's report says it wasn't
investigated, and the gate asks about every IP the alerts name, nothing held back (Week 9 item 7b).
With 05b's L4 memory (Week 9 item 7) the gate also offers facts for promotion, and a learn node runs last:
approve → act → learn → END, or approve → learn → END; it proposes facts about IP ranges from the batch's decisions.

Self-check (no model calls): uv run python 05-multi-agent/pipeline.py --selfcheck
Run:    uv run python 05-multi-agent/pipeline.py      (the two demo alerts in agent.ALERTS; memory in Postgres,
        so a second run sees the first run's reports)
Studio: uv run langgraph dev  → graph "soc_pipeline", input {"alerts": ["<alert text>", ...]} (Studio's own store)
"""
import asyncio
import operator
import os
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, TypedDict

sys.path.insert(0, str(Path(__file__).parent))  # `langgraph dev` loads this file by path; sibling imports need it

from langchain_mcp_adapters.client import MultiServerMCPClient  # noqa: E402
from langchain_mcp_adapters.tools import load_mcp_tools  # noqa: E402
from langgraph.checkpoint.base import BaseCheckpointSaver  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.graph import END, START, StateGraph  # noqa: E402
from langchain.agents.middleware.model_call_limit import ModelCallLimitExceededError  # noqa: E402
from langgraph.runtime import Runtime  # noqa: E402
from langgraph.store.base import BaseStore  # noqa: E402
from langgraph.types import Command, Send  # noqa: E402

from agent import ALERTS, MCP_SERVERS, MODEL, NODE_RETRIES, SYSTEM, UNVERIFIED, build_agent, grounding  # noqa: E402
from langchain_core.messages import AIMessage, HumanMessage  # noqa: E402
from attack import load_attack_store  # noqa: E402
from correlate import (SWEEP_SYSTEM, Incident, ModelCallCap, build_correlator, logged_in, run_sweep,  # noqa: E402
                       with_other_activity)
from gate import act, approver  # noqa: E402
from memory import INCIDENTS, Context, Memory, clock, postgres_store, tenant_of  # noqa: E402
import handoffs  # noqa: E402
import supervisor  # noqa: E402
from handoffs import build_handoffs  # noqa: E402
from supervisor import build_supervisor, transcript  # noqa: E402

# every system prompt a model in this pipeline reads: memory must not keep copies of them (memory.scrub)
PROMPTS = [SYSTEM, SWEEP_SYSTEM, supervisor.RESEARCHER, supervisor.WRITER, supervisor.SUPERVISOR,
           handoffs.RESEARCHER, handoffs.HANDOFF_WRITER]

# "supervisor": researcher + writer under a supervisor (supervisor.py); "handoffs": the two roles in one agent (handoffs.py)
TRIAGE = os.getenv("TRIAGE", "single")
BUILDERS = {"single": lambda tools, memory: build_agent([*tools, memory.tool], memory.system or SYSTEM),
            "supervisor": lambda tools, memory: build_supervisor(tools),  # their researchers import 05's tool
            "handoffs": lambda tools, memory: build_handoffs(tools)}
from tools import make_attack_tool, make_mitigations_tool  # noqa: E402


def capped_report(why: str) -> str:
    """The report for an alert whose triage stopped at its cap: says so, and isn't scored or read as a conclusion."""
    return f"Not investigated: {why}. The gate asks the analyst about this alert's IP unfiltered.\n{UNVERIFIED}"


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
    proposed_blocks: list[dict]  # approval gate: {ip, host, reason} per proposed block
    approved_blocks: list[dict]
    remembered: dict[str, list[str]]  # this batch's log record ids per IP (remember node); outcomes cite them
    outcomes: list[dict]  # the analyst's decision per proposal (gate.outcomes); memory.record keeps them
    held: dict[str, str]  # 05b: IPs the gate holds back, with the analyst's note (sweep node, verified in code)
    fact_decisions: list[dict]  # 05b L4: the analyst's answer on each fact offered for promotion (gate.fact_decisions)
    actions: Annotated[list[str], operator.add]  # what the gate did: rejections from approve, blocks from act
    capped: Annotated[list[str], operator.add]  # agents that stopped at their model-call cap: the gate asks unfiltered


def build_pipeline(tools, store: BaseStore | None = None, checkpointer: BaseCheckpointSaver | None = None,
                   memory: Memory = INCIDENTS):
    # the triage agent gets the memory tool; the sweep doesn't need history
    # shortcut: the supervisor and handoff variants always read 05's memory; pass the tool through if 05b needs them
    assert memory is INCIDENTS or TRIAGE == "single", "another memory needs TRIAGE=single"
    agent = BUILDERS[TRIAGE](tools, memory)
    # 05b: the sweep reads memory too, so outcomes change what the gate proposes (Week 9, item 6); 05's reads none
    correlator = build_correlator(MODEL, tools, memory.tool if memory.sweep else None, memory.sweep or "")
    grep_log = next((t for t in tools if t.name == "grep_log"), None)

    def fan_out(state: BatchState) -> list:
        # one sweep for the batch, plus one triage branch per alert, all in the same superstep
        return ["sweep", *(Send("triage", {"index": i, "alert": a}) for i, a in enumerate(state["alerts"]))]

    async def triage(item: TriageInput) -> dict:
        try:
            result = await agent.ainvoke({"messages": [{"role": "user", "content": item["alert"]}]},
                                         config={"metadata": {"alert": item["index"]}})  # filter one alert in LangSmith
        except ModelCallLimitExceededError as e:  # not retried: a runaway loop is paid for once
            # Week 9 item 7b: the batch goes on, and the gate asks the analyst about every alert's IP (gate.unfiltered).
            # shortcut: the capped run's messages (and its cost) are lost; keep them if a cap needs debugging
            why = f"triage of alert {item['index']} hit its model-call cap: {e}"
            return {"triaged": [{**item, "messages": [HumanMessage(item["alert"]), AIMessage(capped_report(why))]}],
                    "capped": [why]}
        return {"triaged": [{**item, "messages": transcript(result)}]}  # supervisor: subagents' messages too

    async def sweep(state: BatchState, runtime: Runtime[Context]) -> dict:
        try:
            result = await run_sweep(correlator)
        except ModelCallCap as e:  # no incidents to trust and nothing held: the gate proposes every alert's IP
            return {"incidents": [], "sweep_messages": [], "held": {}, "capped": [str(e)]}
        incidents = result["structured_response"].incidents
        held = {}
        if memory.exempt and runtime.store is not None and grep_log is not None:
            # code guards, whatever the sweep wrote: the quote must match the IP's newest rejection in the store, and
            # a successful login from the IP is never held back
            exempt = await memory.exempt(runtime.store, tenant_of(runtime), incidents, clock(runtime))
            held = {ip: note for ip, note in exempt.items() if not await logged_in(grep_log, ip)}
        return {"incidents": incidents, "sweep_messages": result["messages"], "held": held}

    def merge(state: BatchState) -> dict:
        ordered = sorted(state["triaged"], key=lambda t: t["index"])  # branches finish in any order
        return {"reports": [with_other_activity(t["messages"][-1].text, state["incidents"]) for t in ordered]}

    async def remember_reports(state: BatchState, runtime: Runtime[Context]) -> dict:
        # code saves every report, not the agent: memory can't depend on the model remembering to call a tool.
        # The triage report only: the "Other activity" appendix would add the db01 compromise to every alert's record
        if runtime.store is None:
            return {}
        return {"remembered": await memory.remember(runtime.store, tenant_of(runtime), state["triaged"],
                                                    state["incidents"], PROMPTS, clock(runtime))}

    async def learn(state: BatchState, runtime: Runtime[Context]) -> dict:
        # L4: one model call proposes facts from the batch's decisions; put_fact's checks decide what is written
        if runtime.store is None:
            return {}
        return {"actions": await memory.facts.learn(runtime.store, tenant_of(runtime), state.get("outcomes") or [],
                                                    clock(runtime), PROMPTS)}

    builder = StateGraph(BatchState, context_schema=Context)
    # one branch failing (e.g. a rate limit) would fail the whole batch, so model-calling nodes retry first
    builder.add_node("triage", triage, retry_policy=NODE_RETRIES)
    builder.add_node("sweep", sweep, retry_policy=NODE_RETRIES)
    builder.add_node("merge", merge)
    builder.add_node("remember", remember_reports)
    if memory.facts:  # L4: the gate ends in learn, whether or not anything was blocked
        builder.add_node("approve", approver(memory.record, PROMPTS, memory.facts, done="learn"),
                         destinations=("act", "learn"))
        builder.add_node("learn", learn, retry_policy=NODE_RETRIES)
        builder.add_edge("act", "learn")
        builder.add_edge("learn", END)
    else:  # returns Command(goto="act" | END): no outgoing edge needed
        builder.add_node("approve", approver(memory.record, PROMPTS))
        builder.add_edge("act", END)
    builder.add_node("act", act)
    builder.add_conditional_edges(START, fan_out, ["triage", "sweep"])
    # every triage branch and the sweep run in the same superstep, so merge runs once, after all of them
    builder.add_edge("triage", "merge")
    builder.add_edge("sweep", "merge")
    builder.add_edge("merge", "remember")
    builder.add_edge("remember", "approve")
    # nested agents inherit this store and the run's context, so search_past_incidents reads the same memory.
    # interrupt() needs a checkpointer to pause and resume; langgraph dev supplies its own when this is None
    return builder.compile(store=store, checkpointer=checkpointer)


@asynccontextmanager
async def pipeline(store: BaseStore | None = None, checkpointer: BaseCheckpointSaver | None = None,
                   servers: dict = MCP_SERVERS, memory: Memory = INCIDENTS):
    """The compiled graph with its MCP session open; also the `langgraph dev` factory (None: Studio's own).
    `servers`: another ops-mcp config, e.g. one serving a poisoned data folder (08-evals)."""
    # file reads + model load block; off the event loop (langgraph dev rejects blocking calls, and the loop stays free)
    attack_tools = await asyncio.to_thread(lambda: [make_attack_tool(load_attack_store()), make_mitigations_tool()])
    async with MultiServerMCPClient(servers).session("ops") as session:
        yield build_pipeline([*await load_mcp_tools(session), *attack_tools], store, checkpointer, memory)


async def stream(graph, payload, config) -> dict | None:
    """Run until the graph ends or pauses; returns the interrupt payload if it paused."""
    # BLOCKLIST=<path> points the gate at another file (e.g. to try it: the real list already has the sample IPs)
    context = Context(**({"blocklist": os.environ["BLOCKLIST"]} if os.getenv("BLOCKLIST") else {}))
    async for chunk in graph.astream(payload, config, stream_mode="updates", context=context):
        for node, update in chunk.items():
            if node == "__interrupt__":
                return update[0].value
            if node == "triage":
                print(f"  ✓ triage: alert {update['triaged'][0]['index']}")
            elif node == "sweep":
                print(f"  ✓ sweep: {len(update['incidents'])} incidents")
            else:
                print(f"  ✓ {node}")
    return None


def ask_analyst(paused: dict, ask=input) -> dict | str:
    """The gate's question at the terminal, one prompt per proposal, held IP, scope (item 7b) and fact."""
    answer = {p["ip"]: ask(f"  {p['ip']}  {p['reason']}\n  approve / reject? > ").strip() for p in paused["proposals"]}
    for h in paused.get("held", []):  # 05b: held back by an analyst decision; Enter keeps it held
        answer[h["ip"]] = ask(f"  held: {h['ip']}  {h['reason']}  (analyst decision: \"{h['decision']}\")\n"
                              f"  Enter to keep held, or approve > ").strip()
    for r in paused.get("revokes", []):  # 05b L4 (item 7b): approving this IP would revoke a trusted fact
        if answer.get(r["ip"], "").partition(":")[0].strip().lower() == "approve":
            answer[f"scope {r['ip']}"] = ask(f"  approving {r['ip']} revokes {r['fact']}: end it for the whole range "
                                             f"or this IP only? range / ip (Enter: range) > ").strip()
    for f in paused.get("facts", []):  # 05b L4: a fact learned from several decisions, offered for promotion
        answer[f["id"]] = ask(f"  promote fact {f['scope']}: {f['text']}\n"
                              f"  (from {len(f['sources'])} decisions)  approve / reject / Enter to ask later > ").strip()
    # Command(resume={}) wouldn't resume (an empty dict reads as a map of interrupt ids): send a non-dict
    return {k: v for k, v in answer.items() if v} or "no answers"


async def main(alerts: list[str] = ALERTS, memory: Memory = INCIDENTS) -> None:
    # InMemorySaver: the approval happens in this process. A Postgres saver would let it wait for a later process
    config = {"configurable": {"thread_id": uuid.uuid4().hex}}
    async with postgres_store() as store, pipeline(store, InMemorySaver(), memory=memory) as graph:
        paused = await stream(graph, {"alerts": alerts}, config)
        state = (await graph.aget_state(config)).values
        for t, report in zip(sorted(state["triaged"], key=lambda t: t["index"]), state["reports"]):
            check = grounding(t["messages"])
            print(f"\n=== {t['alert'][:70]}…\n{report}")
            print(f"\n[grounding] unsourced links: {sorted(check['unsourced_links']) or 'none'}")
            print(f"[grounding] IDs never retrieved: {sorted(check['unretrieved_ids']) or 'none'}")
        if paused:  # the reports are already in the checkpoint: read them first, then decide
            print(f"\n{paused['question']}")
            await stream(graph, Command(resume=ask_analyst(paused)), config)
        print("\n[actions]", *(await graph.aget_state(config)).values.get("actions", []), sep="\n  ")


async def selfcheck() -> None:
    """No model calls: a batch whose sweep and triage agents all stop at their cap still reaches the gate, with every
    alert's IP proposed and its report marked unverified (Week 9 item 7b)."""
    import tempfile

    from langgraph.store.memory import InMemoryStore

    class Capped:  # stands in for an agent that hit its model-call cap
        async def ainvoke(self, *a, **k):
            raise ModelCallLimitExceededError(thread_count=0, run_count=41, thread_limit=None, run_limit=40)
    global build_correlator
    real = build_correlator, BUILDERS[TRIAGE]
    build_correlator, BUILDERS[TRIAGE] = (lambda *a: Capped()), (lambda tools, memory: Capped())
    try:
        graph = build_pipeline([], InMemoryStore(), InMemorySaver())
    finally:
        build_correlator, BUILDERS[TRIAGE] = real
    alerts = ["SIEM alert: failed SSH logins on web01 from 203.0.113.201.", "WAF alert: probes from 198.51.100.9."]
    cfg = {"configurable": {"thread_id": "capped"}}
    out = await graph.ainvoke({"alerts": alerts}, cfg, context=Context(blocklist=tempfile.mktemp()))
    ask = out["__interrupt__"][0].value
    assert [p["ip"] for p in ask["proposals"]] == ["203.0.113.201", "198.51.100.9"] and ask["held"] == [], ask
    assert len(out["capped"]) == 3 and all(r.endswith(UNVERIFIED) for r in out["reports"]), out["capped"]
    # the scope question at the terminal: asked only for an approval that would revoke a fact; Enter means range
    q = {"proposals": [{"ip": "203.0.113.201", "reason": "r"}, {"ip": "198.51.100.9", "reason": "r"}],
         "revokes": [{"ip": "203.0.113.201", "fact": "fact:203.0.113.192/28"}, {"ip": "198.51.100.9", "fact": "f"}]}
    replies = iter(["approve: contract ended", "reject", "ip"])
    asked = []
    got = ask_analyst(q, lambda prompt: asked.append(prompt) or next(replies))
    assert got == {"203.0.113.201": "approve: contract ended", "198.51.100.9": "reject", "scope 203.0.113.201": "ip"}
    assert len(asked) == 3 and "whole range or this IP only" in asked[2]  # no scope question for the rejection
    assert ask_analyst({"proposals": []}, None) == "no answers"
    print("ok")


if __name__ == "__main__":
    asyncio.run(selfcheck() if "--selfcheck" in sys.argv else main())
