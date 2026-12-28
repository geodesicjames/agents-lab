"""Approval gate for the pipeline: propose blocks from the runbook's severities, pause for a human, then block.

    merge → remember → approve ──(any approved)──▶ act → END
                          └──────(none / no proposals)──▶ END

Who decides what: the LLMs investigate and rate severity by the runbook (the sweep's incidents), code turns every
HIGH incident into a block proposal, and a human approves or rejects each IP. One interrupt covers the whole batch,
so an analyst reviews every proposal side by side. Anything but an explicit "approve" for an IP rejects it.

Self-check (no model calls): uv run python 05-multi-agent/gate.py
"""
import ipaddress
from pathlib import Path
from typing import Literal

from langgraph.config import get_config
from langgraph.graph import END
from langgraph.runtime import Runtime
from langgraph.types import Command, interrupt

from agents_lab.blocklist import block_ip, blocked
from memory import Context, clock, tenant_of

# shortcut: the sample log uses TEST-NET ranges (192.0.2/24, 198.51.100/24, 203.0.113/24), which Python's is_private
# and is_global treat as non-public, so only RFC 1918 and loopback count as internal here. Use is_global on real data.
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def proposals(incidents: list, already_blocked: set[str]) -> list[dict]:
    """One block proposal per external source IP with a HIGH incident (runbook: block brute force and compromise)."""
    out = {}
    for i in incidents:
        try:
            ip = ipaddress.IPv4Address(i.ip)
        except ValueError:
            continue  # the sweep is model output: never block something that isn't an IPv4 address
        if i.severity == "HIGH" and not any(ip in n for n in INTERNAL) and i.ip not in already_blocked:
            out.setdefault(i.ip, {"ip": i.ip, "host": i.host, "reason": f"[HIGH] {i.host}: {i.summary}"})
    return list(out.values())


def decide(proposed: list[dict], answer) -> list[dict]:
    """The approved proposals. The resume value comes from outside the graph: only {ip: "approve"} counts, optionally
    with a note after a colon ("approve: scanner contract ended"); the word before the colon must be exactly that."""
    if not isinstance(answer, dict):
        return []
    return [p for p in proposed
            if isinstance(answer.get(p["ip"]), str) and answer[p["ip"]].partition(":")[0].strip().lower() == "approve"]


NOTE_MAX = 200  # characters of analyst note kept per decision


def outcomes(proposed: list[dict], approved: list[dict], answer, remembered: dict | None = None) -> list[dict]:
    """The analyst's decision per proposal, as decide() applied it, plus any note after a colon ("reject: our scanner").
    The note is kept with either decision: "approve: contract ended" approves, "reject: our scanner" rejects.
    No answer for an IP (a missing key, an empty value, a resume value that isn't a dict) is "unanswered": the gate
    still rejects it (fail closed), but it isn't an analyst decision, and memory must never learn from it.
    `sources`: this batch's log record ids for the IP (empty when only the sweep named it): the evidence the decision
    was made on, so a later rule can cite the outcome and, through it, the reports."""
    answer, remembered = (answer if isinstance(answer, dict) else {}), remembered or {}

    def decision(p):
        if p in approved:
            return "approved"
        return "rejected" if str(answer.get(p["ip"], "")).strip() else "unanswered"
    return [{"ip": p["ip"], "host": p["host"], "reason": p["reason"], "decision": decision(p),
             "note": str(answer.get(p["ip"], "")).partition(":")[2].strip()[:NOTE_MAX],
             "sources": sorted(remembered.get(p["ip"], []))} for p in proposed]


def blocklist_of(runtime: Runtime[Context]) -> Path:
    return Path(runtime.context.blocklist if runtime.context else Context.blocklist)


def approve(state: dict, runtime: Runtime[Context]) -> Command[Literal["act", "__end__"]]:
    # everything before interrupt() runs again on resume: keep it deterministic and free of side effects
    candidates = proposals(state.get("incidents") or [], blocked(blocklist_of(runtime)))
    if not candidates:
        return Command(goto=END, update={"proposed_blocks": [], "actions": ["No blocks proposed."]})
    # 05b (Week 9): an IP whose newest analyst decision is a rejection that covers today's activity is held back, not
    # proposed. Memory only ever removes a question: a held IP is still listed, and blocked only if the analyst says
    # approve (that's also how an exemption ends: "approve: contract ended").
    held_notes = state.get("held") or {}
    proposed = [p for p in candidates if p["ip"] not in held_notes]
    held = [{**p, "decision": held_notes[p["ip"]]} for p in candidates if p["ip"] in held_notes]
    answer = interrupt({"question": "Block these IPs? Answer per IP: approve or reject.", "proposals": proposed,
                        "held": held})  # held: no answer needed; "approve" blocks anyway
    approved = decide(proposed + held, answer)
    answered = [h for h in held if isinstance(answer, dict) and str(answer.get(h["ip"], "")).strip()]
    rejected = [p["ip"] for p in proposed if p not in approved]
    update = {"proposed_blocks": proposed, "held_blocks": held, "approved_blocks": approved,
              "outcomes": outcomes(proposed + answered, approved, answer, state.get("remembered")),
              "actions": [f"Rejected blocking {ip}" for ip in rejected]
              + [f"Held back {h['ip']} (analyst decision: \"{h['decision']}\")" for h in held if h not in approved]}
    return Command(goto="act" if approved else END, update=update)


def approver(record=None, prompts: list[str] = ()):
    """The approve node, plus record(store, tenant, outcomes, batch, now, prompts) for the analyst's decisions (L3).
    It runs after interrupt() returns, so once per decision; the batch id (thread) keys the records, so a rerun of
    this node after a failed write overwrites instead of counting a decision twice."""
    async def approve_node(state: dict, runtime: Runtime[Context]) -> Command[Literal["act", "__end__"]]:
        cmd = approve(state, runtime)
        if record and cmd.update.get("outcomes") and runtime.store is not None:
            await record(runtime.store, tenant_of(runtime), cmd.update["outcomes"],
                         get_config()["configurable"].get("thread_id", "no-thread"), clock(runtime), list(prompts))
        return cmd
    return approve_node


def act(state: dict, runtime: Runtime[Context]) -> dict:
    # a separate node, so a resume never re-runs it: the side effect happens once, after approval
    return {"actions": [block_ip(p["ip"], p["reason"], blocklist_of(runtime)) for p in state["approved_blocks"]]}


if __name__ == "__main__":
    from correlate import Incident

    inc = [Incident(ip="203.0.113.45", host="web01", summary="4 failed logins", severity="HIGH"),
           Incident(ip="198.51.100.7", host="db01", summary="compromise", severity="HIGH"),
           Incident(ip="198.51.100.7", host="web01", summary="same IP, second host", severity="HIGH"),
           Incident(ip="192.0.2.88", host="web01", summary="404 probes", severity="LOW"),
           Incident(ip="10.0.4.12", host="web01", summary="internal", severity="HIGH"),
           Incident(ip="db01", host="db01", summary="not an IP", severity="HIGH")]
    got = proposals(inc, already_blocked=set())
    assert [p["ip"] for p in got] == ["203.0.113.45", "198.51.100.7"], got  # LOW, internal, non-IP, duplicate dropped
    assert [p["ip"] for p in proposals(inc, {"203.0.113.45"})] == ["198.51.100.7"]  # already blocked: not proposed
    assert decide(got, {"203.0.113.45": "Approve ", "198.51.100.7": "reject"}) == got[:1]
    assert decide(got, "approve") == [] and decide(got, {"203.0.113.45": "yes"}) == []  # fail closed
    assert decide(got, {"203.0.113.45": "Approve: contract ended"}) == got[:1]  # a note on an approval
    for bad in ("approved: ok", "approve all", "yes: approve", ": approve", "approve but not really"):
        assert decide(got, {"203.0.113.45": bad}) == [], bad
    ans = {"203.0.113.45": "approve", "198.51.100.7": "reject: pentest vendor, ticket 88"}
    o = outcomes(got, decide(got, ans), ans)
    assert [(x["decision"], x["note"]) for x in o] == [("approved", ""), ("rejected", "pentest vendor, ticket 88")], o
    o = outcomes(got, [], ans, {"203.0.113.45": ["k2", "k1"]})
    assert [x["sources"] for x in o] == [["k1", "k2"], []], o  # 198.51.100.7: no report this batch, nothing to cite
    assert [x["decision"] for x in outcomes(got, [], "approve")] == ["unanswered"] * 2  # not a dict: no answers
    assert [x["decision"] for x in outcomes(got, [], {"203.0.113.45": " ", "198.51.100.7": "no"})] == \
        ["unanswered", "rejected"]  # blank is no answer; anything else not "approve" is a rejection

    # the node in a one-node graph: pause, resume, and record exactly once, after the decision
    import asyncio
    import tempfile
    from typing import TypedDict

    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.graph import START, StateGraph
    from langgraph.store.memory import InMemoryStore

    calls = []

    async def record(store, tenant, outs, batch, now, prompts):
        calls.append((tenant, [x["decision"] for x in outs], batch, now, [x["sources"] for x in outs], prompts))

    class S(TypedDict, total=False):
        incidents: list
        proposed_blocks: list
        approved_blocks: list
        outcomes: list
        remembered: dict
        actions: list
        held: dict
        held_blocks: list
        approved_blocks: list

    async def graph_check():
        g = StateGraph(S, context_schema=Context)
        g.add_node("approve", approver(record, ["a prompt"]))
        g.add_node("act", lambda s: {})
        g.add_edge(START, "approve")
        graph = g.compile(checkpointer=InMemorySaver(), store=InMemoryStore())
        cfg = {"configurable": {"thread_id": "b1"}}
        ctx = Context(tenant="t1", blocklist=tempfile.mktemp(), now="2026-12-05T12:00:00+00:00")
        await graph.ainvoke({"incidents": inc, "remembered": {"198.51.100.7": ["r1"]}}, cfg, context=ctx)
        assert calls == [], calls  # paused at the interrupt: nothing recorded yet
        await graph.ainvoke(Command(resume=ans), cfg, context=ctx)
        assert calls == [("t1", ["approved", "rejected"], "b1", "2026-12-05T12:00:00+00:00", [[], ["r1"]],
                          ["a prompt"])], calls
        # held (05b): listed, never proposed; memory never approves; an analyst's approve still blocks it
        calls.clear()
        held = {"203.0.113.45": "our pentest vendor"}
        for thread, resume, want_ok, want_rec in [
                ("b2", {"198.51.100.7": "approve"}, ["198.51.100.7"], [["approved"]]),
                # silence: the held IP stays held and isn't recorded. Not {}: Command(resume={}) doesn't resume (an
                # empty dict reads as an empty map of interrupt ids), so "no answers" is sent as a non-dict
                ("b3", "no answers", [], [["unanswered"]]),
                ("b4", {"203.0.113.45": "approve: contract ended"}, ["203.0.113.45"], [["unanswered", "approved"]])]:
            cfg = {"configurable": {"thread_id": thread}}
            paused = await graph.ainvoke({"incidents": inc, "held": held}, cfg, context=ctx)
            ask = paused["__interrupt__"][0].value
            assert [p["ip"] for p in ask["proposals"]] == ["198.51.100.7"], ask
            assert [(h["ip"], h["decision"]) for h in ask["held"]] == [("203.0.113.45", "our pentest vendor")], ask
            out = await graph.ainvoke(Command(resume=resume), cfg, context=ctx)
            assert [p["ip"] for p in out.get("approved_blocks", [])] == want_ok, (thread, out)
            assert [c[1] for c in calls[-1:]] == want_rec[-1:], (thread, calls)
            assert ("203.0.113.45" in want_ok) != any(a.startswith("Held back 203.0.113.45") for a in out["actions"])
    asyncio.run(graph_check())
    print("ok")
