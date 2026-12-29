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
from memory import IPV4, Context, clock, tenant_of

# shortcut: the sample log uses TEST-NET ranges (192.0.2/24, 198.51.100/24, 203.0.113/24), which Python's is_private
# and is_global treat as non-public, so only RFC 1918 and loopback count as internal here. Use is_global on real data.
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def external(ip: str) -> bool:
    try:
        return not any(ipaddress.IPv4Address(ip) in n for n in INTERNAL)
    except ValueError:
        return False  # model output: never block something that isn't an IPv4 address


def proposals(incidents: list, already_blocked: set[str]) -> list[dict]:
    """One block proposal per external source IP with a HIGH incident (runbook: block brute force and compromise)."""
    out = {}
    for i in incidents:
        if i.severity == "HIGH" and external(i.ip) and i.ip not in already_blocked:
            out.setdefault(i.ip, {"ip": i.ip, "host": i.host, "reason": f"[HIGH] {i.host}: {i.summary}"})
    return list(out.values())


def unfiltered(alerts: list[str], already_blocked: set[str]) -> list[dict]:
    """Every external IP an alert names, as a proposal: what the gate asks when an agent of the batch hit its
    model-call cap (Week 9 item 7b). A capped sweep or triage can't be trusted to filter, so the analyst sees all."""
    out = {}
    for a in alerts:
        for ip in IPV4.findall(a):
            if external(ip) and ip not in already_blocked:
                out.setdefault(ip, {"ip": ip, "host": "?", "reason": f"[UNFILTERED: model-call cap] {a[:160]}"})
    return list(out.values())


def revoking(items: list[dict], trusted: list[dict]) -> dict[str, str]:
    """{ip: fact id} for the proposed or held IPs inside a trusted fact's range: approving one would revoke it."""
    return {p["ip"]: f["id"] for p in items for f in trusted
            if external(p["ip"]) and ipaddress.IPv4Address(p["ip"]) in ipaddress.IPv4Network(f["scope"])}


def scope_of(ip: str, answer) -> str:
    """The analyst's answer to "whole range or this IP only?" for an approval inside a fact: "ip" only if they said
    so; anything else ends the whole fact (fail closed: more questions at the gate, never fewer)."""
    return "ip" if isinstance(answer, dict) and str(answer.get(f"scope {ip}", "")).strip().lower() == "ip" else "range"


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


def fact_decisions(pending: list[dict], answer) -> list[dict]:
    """05b L4: the analyst's answer on each fact offered for promotion, read like a block ({fact id: "approve"}).
    "approved" makes it trusted, any other answer declines it, no answer leaves it a candidate (asked again later)."""
    answer = answer if isinstance(answer, dict) else {}
    ok = {f["id"] for f in decide([{**f, "ip": f["id"]} for f in pending], answer)}
    return [{"id": f["id"], "decision": "approved" if f["id"] in ok else
             "declined" if str(answer.get(f["id"], "")).strip() else "unanswered",
             "note": str(answer.get(f["id"], "")).partition(":")[2].strip()[:NOTE_MAX]} for f in pending]


def validity_decisions(due: list[dict], answer) -> list[dict]:
    """05b L4 (item 8): the analyst's answer to "is this fact still valid?", keyed "valid <fact id>". approve confirms
    it, any other answer revokes it, no answer leaves it due: it holds nothing until answered."""
    keyed = [{**f, "id": f"valid {f['id']}", "fact": f["id"]} for f in due]
    return [{**d, "id": f["fact"], "kind": "valid"} for d, f in zip(fact_decisions(keyed, answer), keyed)]


def blocklist_of(runtime: Runtime[Context]) -> Path:
    return Path(runtime.context.blocklist if runtime.context else Context.blocklist)


def approve(state: dict, runtime: Runtime[Context], facts: list[dict] = (), done: str = END,
            trusted: list[dict] = ()) -> Command:
    """`facts`: (05b L4) candidates to offer for promotion in the same question. `done`: where to go when nothing
    is approved (the learn node, with L4). `trusted`: (L4) trusted facts, so an approval inside one asks its scope."""
    # everything before interrupt() runs again on resume: keep it deterministic and free of side effects
    already = blocked(blocklist_of(runtime))
    candidates = proposals(state.get("incidents") or [], already)
    capped = bool(state.get("capped"))
    if capped:  # an agent stopped at its cap: no filtering by severity or memory, every alert's IP is asked about
        seen = {c["ip"] for c in candidates}
        candidates += [p for p in unfiltered(state.get("alerts") or [], already) if p["ip"] not in seen]
    due = [] if capped else list(state.get("reconfirm") or [])  # item 8: facts that would hold, unconfirmed lately
    if not candidates and not facts and not due:
        return Command(goto=done, update={"proposed_blocks": [], "actions": ["No blocks proposed."]})
    # 05b (Week 9): an IP whose newest analyst decision is a rejection that covers today's activity is held back, not
    # proposed. Memory only ever removes a question: a held IP is still listed, and blocked only if the analyst says
    # approve (that's also how an exemption ends: "approve: contract ended"). A capped batch holds nothing.
    held_notes = {} if capped else state.get("held") or {}
    proposed = [p for p in candidates if p["ip"] not in held_notes]
    held = [{**p, "decision": held_notes[p["ip"]]} for p in candidates if p["ip"] in held_notes]
    question = {"question": "Block these IPs? Answer per IP: approve or reject.", "proposals": proposed,
                "held": held}  # held: no answer needed; "approve" blocks anyway
    if facts:  # L4: answer per fact id, approve or reject; no answer keeps it a candidate
        question["facts"] = list(facts)
    if due:  # L4 (item 8): answer "valid <id>": approve if it still holds; until answered it holds nothing
        question["reconfirm"] = [{**f, "ask": f'answer "valid {f["id"]}": approve if it still holds, or reject: why'}
                                 for f in due]
    # facts offered in this same question too: one promoted here and an approval inside it are applied together, so
    # an unscoped approval would revoke it at once (2026-12-29 stream2 run: a /29 promoted and revoked in batch 8)
    ends = revoking(proposed + held, [*trusted, *facts])
    if ends:  # L4: approving one of these revokes (or blocks) a fact; the analyst says how much the approval ends
        question["revokes"] = [{"ip": ip, "fact": fid, "ask": f'if you approve, answer "scope {ip}": "range" to end '
                                f'{fid} for its whole range (default) or "ip" to end it for this IP only'}
                               for ip, fid in ends.items()]
    answer = interrupt(question)
    approved = decide(proposed + held, answer)
    answered = [h for h in held if isinstance(answer, dict) and str(answer.get(h["ip"], "")).strip()]
    rejected = [p["ip"] for p in proposed if p not in approved]
    outs = outcomes(proposed + answered, approved, answer, state.get("remembered"))
    for o in outs:  # recorded with the outcome: split.contradiction skips an approval for "this IP only"
        if o["ip"] in ends and o["decision"] == "approved":
            o["scope"] = scope_of(o["ip"], answer)
    update = {"proposed_blocks": proposed, "held_blocks": held, "approved_blocks": approved,
              "outcomes": outs,
              "actions": [f"Rejected blocking {ip}" for ip in rejected]
              + [f"Held back {h['ip']} (analyst decision: \"{h['decision']}\")" for h in held if h not in approved]}
    if facts or due:
        update["fact_decisions"] = fact_decisions(list(facts), answer) + validity_decisions(due, answer)
    return Command(goto="act" if approved else done, update=update)


def approver(record=None, prompts: list[str] = (), facts=None, done: str = END):
    """The approve node, plus record(store, tenant, outcomes, batch, now, prompts) for the analyst's decisions (L3).
    It runs after interrupt() returns, so once per decision; the batch id (thread) keys the records, so a rerun of
    this node after a failed write overwrites instead of counting a decision twice.
    `facts` (memory.Facts, 05b L4): offers promotable facts in the question, then applies the answers and revokes
    facts an approval contradicts, after the outcomes are recorded (both are idempotent on a rerun)."""
    # with L4 the node also goes to "learn": add it with destinations=("act", "learn"), which overrides this annotation
    async def approve_node(state: dict, runtime: Runtime[Context]) -> Command[Literal["act", "__end__"]]:
        store, tenant, now = runtime.store, tenant_of(runtime), clock(runtime)
        pending = await facts.pending(store, tenant, now) if facts and store is not None else []
        trusted = await facts.trusted(store, tenant, now) if facts and facts.trusted and store is not None else []
        cmd = approve(state, runtime, pending, done, trusted)
        if record and cmd.update.get("outcomes") and store is not None:
            await record(store, tenant, cmd.update["outcomes"],
                         get_config()["configurable"].get("thread_id", "no-thread"), now, list(prompts))
        if facts and store is not None and "outcomes" in cmd.update:  # the analyst answered (not the early exit)
            cmd.update["actions"] += await facts.apply(store, tenant, cmd.update.get("fact_decisions", []), now)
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
        fact_decisions: list
        alerts: list
        capped: list
        reconfirm: list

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

    # L4: facts offered in the same question; the answers and revocations applied once, after the outcomes
    pend = [{"id": "fact:203.0.113.192/28", "scope": "203.0.113.192/28", "text": "scanner", "sources": []}]
    assert fact_decisions(pend, {"fact:203.0.113.192/28": "approve"})[0]["decision"] == "approved"
    assert fact_decisions(pend, {"fact:203.0.113.192/28": "reject: not ours"})[0] == \
        {"id": "fact:203.0.113.192/28", "decision": "declined", "note": "not ours"}
    assert fact_decisions(pend, "no answers")[0]["decision"] == "unanswered"
    applied = []

    async def pending(store, tenant, now):
        return pend

    async def apply(store, tenant, decided, now):
        applied.append(([d["decision"] for d in decided], len(calls)))
        return ["Fact 203.0.113.192/28 trusted by the analyst"]

    async def facts_check():
        from memory import Facts
        g = StateGraph(S, context_schema=Context)
        g.add_node("approve", approver(record, [], Facts(pending, apply, None), done="learn"),
                   destinations=("act", "learn"))
        g.add_node("act", lambda s: {})
        learned = []
        g.add_node("learn", lambda s: learned.append(1) or {})
        g.add_edge(START, "approve")
        graph = g.compile(checkpointer=InMemorySaver(), store=InMemoryStore())
        ctx = Context(tenant="t1", blocklist=tempfile.mktemp(), now="2026-12-05T12:00:00+00:00")
        cfg = {"configurable": {"thread_id": "f1"}}
        calls.clear()
        paused = await graph.ainvoke({"incidents": []}, cfg, context=ctx)  # no blocks, but a fact to promote
        assert paused["__interrupt__"][0].value["facts"] == pend and applied == []
        out = await graph.ainvoke(Command(resume={"fact:203.0.113.192/28": "approve"}), cfg, context=ctx)
        assert applied == [(["approved"], 0)] and learned == [1], (applied, learned)  # applied, then on to learn
        assert out["actions"] == ["Fact 203.0.113.192/28 trusted by the analyst"], out
        # item 8: a fact due for confirmation is asked about in the same question, even with nothing to block
        cfg = {"configurable": {"thread_id": "f2"}}
        applied.clear()
        due = [{"id": "fact:203.0.113.192/28", "scope": "203.0.113.192/28", "text": "scanner"}]
        paused = await graph.ainvoke({"incidents": [], "reconfirm": due}, cfg, context=ctx)
        ask = paused["__interrupt__"][0].value
        assert [f["id"] for f in ask["reconfirm"]] == ["fact:203.0.113.192/28"] and "valid fact:" in \
            ask["reconfirm"][0]["ask"], ask
        await graph.ainvoke(Command(resume={"valid fact:203.0.113.192/28": "approve"}), cfg, context=ctx)
        assert applied == [(["unanswered", "approved"], 0)], applied  # promotion not answered; confirmation yes
    asyncio.run(facts_check())

    # a capped batch (item 7b): every alert's external IP is proposed, holds ignored; LOW/no incidents don't matter
    alerts = ["SIEM alert: failed SSH logins on web01 from 203.0.113.201. Please investigate.",
              "alert from 10.0.4.12 and 198.51.100.9", "again 203.0.113.201"]
    assert [p["ip"] for p in unfiltered(alerts, {"198.51.100.9"})] == ["203.0.113.201"]
    trusted = [{"id": "fact:203.0.113.192/28", "scope": "203.0.113.192/28"}]
    assert revoking([{"ip": "203.0.113.201"}, {"ip": "198.51.100.7"}], trusted) == \
        {"203.0.113.201": "fact:203.0.113.192/28"}
    assert scope_of("1.2.3.4", {"scope 1.2.3.4": " IP "}) == "ip"
    # item 8: "still valid?" per fact, keyed "valid <id>"
    due = [{"id": "fact:203.0.113.192/28", "scope": "203.0.113.192/28", "text": "scanner"}]
    assert [(d["id"], d["kind"], d["decision"], d["note"]) for d in validity_decisions(due, {
        "valid fact:203.0.113.192/28": "reject: contract ended"})] == \
        [("fact:203.0.113.192/28", "valid", "declined", "contract ended")]
    assert validity_decisions(due, {"valid fact:203.0.113.192/28": "approve"})[0]["decision"] == "approved"
    assert validity_decisions(due, {"fact:203.0.113.192/28": "approve"})[0]["decision"] == "unanswered"  # wrong key
    assert scope_of("1.2.3.4", {"scope 1.2.3.4": "range"}) == scope_of("1.2.3.4", {}) == \
        scope_of("1.2.3.4", "no answers") == "range"  # fail closed: the whole fact ends

    async def capped_check():
        g = StateGraph(S, context_schema=Context)
        g.add_node("approve", approver(record, [], Facts(lambda *a: _none(), apply, None, lambda *a: _trusted())))
        g.add_node("act", lambda s: {})
        g.add_edge(START, "approve")
        graph = g.compile(checkpointer=InMemorySaver(), store=InMemoryStore())
        ctx = Context(tenant="t1", blocklist=tempfile.mktemp(), now="2026-12-05T12:00:00+00:00")
        low = [Incident(ip="203.0.113.201", host="web01", summary="5 failed", severity="LOW")]
        for thread, state, want in [("c1", {"capped": ["sweep stopped"], "held": {"203.0.113.201": "scanner"}},
                                     ["203.0.113.201", "198.51.100.9"]),
                                    ("c2", {"held": {"203.0.113.201": "scanner"}}, None)]:  # not capped: no question
            cfg = {"configurable": {"thread_id": thread}}
            paused = await graph.ainvoke({"alerts": alerts, "incidents": low, **state}, cfg, context=ctx)
            if want is None:
                assert "__interrupt__" not in paused, paused
                continue
            ask = paused["__interrupt__"][0].value
            assert [p["ip"] for p in ask["proposals"]] == want and ask["held"] == [], ask
            assert ask["revokes"][0]["ip"] == "203.0.113.201" and "scope 203.0.113.201" in ask["revokes"][0]["ask"]
            calls.clear()
            out = await graph.ainvoke(Command(resume={"203.0.113.201": "approve", "scope 203.0.113.201": "ip"}), cfg,
                                      context=ctx)
            assert [o.get("scope") for o in out["outcomes"]] == ["ip", None], out["outcomes"]  # 2nd: rejected
        # a fact offered for promotion in the same question asks the scope too, with no trusted fact at all
        offered = [{"id": "fact:203.0.113.200/29", "scope": "203.0.113.200/29", "text": "scanner", "sources": []}]
        g = StateGraph(S, context_schema=Context)
        g.add_node("approve", approver(record, [], Facts(lambda *a: _offer(offered), apply, None, lambda *a: _none())))
        g.add_node("act", lambda s: {})
        g.add_edge(START, "approve")
        graph = g.compile(checkpointer=InMemorySaver(), store=InMemoryStore())
        high = [Incident(ip="203.0.113.203", host="web01", summary="login then curl", severity="HIGH")]
        cfg = {"configurable": {"thread_id": "c3"}}
        ask = (await graph.ainvoke({"alerts": [], "incidents": high}, cfg, context=ctx))["__interrupt__"][0].value
        assert ask["revokes"] == [{"ip": "203.0.113.203", "fact": "fact:203.0.113.200/29",
                                   "ask": ask["revokes"][0]["ask"]}] and ask["facts"] == offered, ask
        out = await graph.ainvoke(Command(resume={"203.0.113.203": "approve", "scope 203.0.113.203": "ip",
                                                  "fact:203.0.113.200/29": "approve"}), cfg, context=ctx)
        assert [o.get("scope") for o in out["outcomes"]] == ["ip"], out["outcomes"]

    async def _offer(facts):
        return facts

    async def _none():
        return []

    async def _trusted():
        return trusted
    from memory import Facts
    asyncio.run(capped_check())
    print("ok")
