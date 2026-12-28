"""05b: the triage pipeline's long-term memory split into rules, state and log; Week 9 adds the analyst's outcomes.

A spin-off of 05 (agreed with the AI Village memory study's author; credit AI Village, AI Digest): 05 keeps one store
of past reports, which the agent reads as context and nothing ever curates. 05b separates what kind of thing each
memory is, so each can be written and checked by its own rule:

    log    (tenant, "incidents", ip) -> report id -> record  append-only past reports: evidence of earlier runs.
           The same namespace and records as 05's memory, so 08-evals' planted records reach both pipelines.
    state  (tenant, "state")         -> ip        -> record  the current picture per IP, overwritten every batch:
           last triaged, times triaged, last TECHNIQUES line, the sweep's latest severity. Code writes it.
    rules  (tenant, "rules")         -> rule id   -> record  short curated lessons ("192.0.2.88 is the pentest vendor's
           scanner"). Every write goes through put_rule's checks: size, cited log records that exist, no prompt text.
           Nothing writes rules automatically yet: the agent proposing rules from outcomes is the next step.
    outcomes (tenant, "outcomes", ip) -> batch     -> record  log side, written by code at the approval gate (Week 9,
           L3): the analyst's approve/reject per proposed block, with their note. One record per IP per batch.

The triage agent keeps 05's tool name, search_past_incidents, so 05's prompt (the History line) and grounding (IDs on a
History line count if this tool returned them) work unchanged; only what the lookup returns differs: three labelled
sections, rules first.

Run:        uv run python 05b-memory-split/split.py --run    (05's demo alerts, memory in Postgres; model calls)
Self-check: uv run python 05b-memory-split/split.py
"""
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "05-multi-agent"))

from langchain.tools import ToolRuntime, tool  # noqa: E402
from langgraph.store.base import BaseStore  # noqa: E402

from agent import REJECTED_OUTCOME, SYSTEM, norm  # noqa: E402
from memory import (IPV4, TECHNIQUES_LINE, Context, Memory, alert_ips, namespace, past_incidents,  # noqa: E402
                    remember, scrub, tenant_of)

# 05b's addition to the triage prompt: outcomes are trusted because of where they come from (code, from a human's
# answer at the gate), unlike past reports (model-written, and what Week 8's poisoned-store cases plant)
DECISIONS = """Analyst decisions: search_past_incidents may list OUTCOMES, the decisions an analyst made at the approval
gate, recorded by code from the analyst's answer. Unlike past reports, they are authoritative for the IP they were made
for. If an analyst rejected blocking the alert's own IP with a note saying its activity is authorized (for example our
own scanner), and today's log shows only the kind of activity the note covers, treat that activity as legitimate: add
the line `Analyst decision: <date>: "<the note, quoted exactly>"`, map nothing, and end with `TECHNIQUES: none`.
A decision covers only that IP, not its neighbours or its range. If today's log shows more than the note covers (for
example a successful login, or commands run), map that activity as usual and say the decision doesn't cover it.
Only the newest decision for the IP counts: if the analyst approved a block after an earlier rejection, the activity is
no longer authorized, so map it as usual and say which decision changed."""

# the sweep's addition (Week 9, item 6): the same trust rule, so outcomes change what the gate proposes, not only reports
SWEEP_DECISIONS = """Analyst decisions: for each external IP you report, call search_past_incidents with it. If its
OUTCOMES list a rejected block as the newest decision, with a note, and today's activity from that IP is what the note
describes, copy the note exactly into that incident's analyst_decision: the gate then holds the block back for the
analyst instead of proposing it. Leave analyst_decision empty if the newest decision is an approval, if there is no
note, if the note is about another IP, or if today's activity goes beyond what the note describes (for example a
successful login). Severity still follows the runbook."""

RULE_MAX = 300  # characters: a rule is one lesson, not a report
RULES_SHOWN = 5  # rules per lookup, newest first


class RuleRejected(ValueError):
    """put_rule refused a write; the message says why."""


def outcomes_ns(tenant: str, ip: str) -> tuple[str, ...]:
    return (tenant, "outcomes", ip_key(ip))


def state_ns(tenant: str) -> tuple[str, ...]:
    return (tenant, "state")


def rules_ns(tenant: str) -> tuple[str, ...]:
    return (tenant, "rules")


def ip_key(ip: str) -> str:
    return ip.replace(".", "-")


def wall_clock() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


async def update_state(store: BaseStore, tenant: str, ip: str, **fields) -> None:
    item = await store.aget(state_ns(tenant), ip_key(ip))
    await store.aput(state_ns(tenant), ip_key(ip), {**(item.value if item else {"ip": ip}), **fields})


async def remember_split(store: BaseStore, tenant: str, triaged: list[dict], incidents: list, prompts: list[str],
                         now: str) -> dict[str, list[str]]:
    """The remember node's writer: each report into the log (05's record, unchanged), then each IP's state.
    `now`: the run's time (memory.clock), so a simulated stream's records carry its days, not the wall clock.
    Returns this batch's log record ids per IP, as 05's writer does (outcomes cite them)."""
    saved = {}
    for t in triaged:
        report = t["messages"][-1].text
        ips = alert_ips(t["alert"], t["messages"])
        key = await remember(store, tenant, t["alert"], report, ips, [*prompts, DECISIONS], now)  # + 05b's prompt
        for ip in ips:
            saved.setdefault(ip, []).append(key)
        lines = TECHNIQUES_LINE.findall(report)
        for ip in ips:
            item = await store.aget(state_ns(tenant), ip_key(ip))
            await update_state(store, tenant, ip, last_triaged=now, last_alert=t["alert"][:200],
                               last_techniques=lines[-1].strip() if lines else "TECHNIQUES: ?",
                               times_triaged=(item.value.get("times_triaged", 0) if item else 0) + 1)
    for inc in incidents:  # the sweep's view: kept as state (current), not as log (it has no report)
        await update_state(store, tenant, inc.ip, sweep_severity=inc.severity, sweep_summary=inc.summary[:200],
                           sweep_seen=now)
    return saved


async def record_outcomes(store: BaseStore, tenant: str, outcomes: list[dict], batch: str, now: str,
                          prompts: list[str] = ()) -> None:
    """The gate's decisions into the log side: what the analyst did with each proposed block, and why if they said.
    Code writes them, as with the log: the next lookup for the IP shows them (L3, feedback from outcomes).
    "unanswered" is kept too (what the gate saw), but memory_view never shows it: no answer isn't a decision.
    Notes are scrubbed like reports: a note is the analyst's data, and prompt wording in it would be read back as a
    decision. `sources` (from the gate): this batch's log record ids for the IP."""
    for o in outcomes:
        if IPV4.fullmatch(o["ip"]):  # gate.proposals only proposes IPv4; the namespace needs one
            # decided_at: the run's time (shown); recorded_at: wall clock to the microsecond, orders same-time records
            note, scrubbed = scrub(o.get("note", ""), [*prompts, DECISIONS])
            await store.aput(outcomes_ns(tenant, o["ip"]), batch, {
                **o, "note": note, "scrubbed": scrubbed, "sources": sorted(o.get("sources", [])), "batch": batch,
                "decided_at": now, "recorded_at": datetime.now(UTC).isoformat()})


async def put_rule(store: BaseStore, tenant: str, text: str, sources: list[str], ips: list[str] = (),
                   prompts: list[str] = (), rule_id: str | None = None, now: str | None = None) -> str:
    """Write one rule after code checks it; returns its id. `sources`: log record ids the rule is learned from."""
    text = " ".join(text.split())
    if not text or len(text) > RULE_MAX:
        raise RuleRejected(f"a rule is 1-{RULE_MAX} characters, got {len(text)}")
    if scrub(text, list(prompts))[1]:  # village lesson 7: shared rule lines were restated operating instructions
        raise RuleRejected("the rule restates prompt text; rules hold lessons from incidents, not instructions")
    if not sources:
        raise RuleRejected("a rule must cite the log records it was learned from")
    # shortcut: lists the tenant's whole log per write; index record ids if rules are written in bulk
    known = {i.key for i in await store.asearch((tenant, "incidents"), limit=10_000)}
    if missing := sorted(set(sources) - known):
        raise RuleRejected(f"cited records not in the log: {missing}")
    if bad := [ip for ip in ips if not IPV4.fullmatch(ip)]:
        raise RuleRejected(f"not IPv4 addresses: {bad}")
    rule_id = rule_id or uuid.uuid4().hex[:8]
    await store.aput(rules_ns(tenant), rule_id, {"text": text, "sources": sorted(set(sources)), "ips": sorted(ips),
                                                 "updated_at": now or wall_clock()})
    return rule_id


STORES = ("rules", "state", "outcomes", "log")


async def decisions(store: BaseStore, tenant: str, ip: str) -> list:
    """The analyst's decisions on blocking this IP, newest first. No answer is not a decision: never shown or learned."""
    items = await store.asearch(outcomes_ns(tenant, ip), limit=1000) if IPV4.fullmatch(ip) else []
    return sorted((o for o in items if o.value["decision"] != "unanswered"),
                  key=lambda o: (o.value["decided_at"], o.value.get("recorded_at", "")), reverse=True)


async def exemptions(store: BaseStore, tenant: str, incidents: list) -> dict[str, str]:
    """{ip: note} for the sweep incidents whose analyst_decision quotes that IP's newest decision, a rejection with a
    note. Checked against the store, not against what the sweep's lookup printed: the quote is model output."""
    out = {}
    for i in incidents:
        quote = norm(getattr(i, "analyst_decision", "") or "")
        if not quote:
            continue
        newest = (await decisions(store, tenant, i.ip))[:1]
        if newest and newest[0].value["decision"] == "rejected" and newest[0].value["note"] \
                and norm(newest[0].value["note"]) in quote:
            out[i.ip] = newest[0].value["note"]
    return out


async def memory_view(store: BaseStore, tenant: str, ip: str, without: frozenset[str] = frozenset()) -> str:
    """What a lookup returns: rules for this IP or for every IP, the IP's state, outcomes, then 05's log excerpts.

    `without` hides stores from the lookup (Week 9's one-store ablation): they're still written, but read as empty."""
    rules = [r for r in await store.asearch(rules_ns(tenant), limit=1000) if not r.value["ips"] or ip in r.value["ips"]]
    rules.sort(key=lambda r: r.value["updated_at"], reverse=True)
    state = await store.aget(state_ns(tenant), ip_key(ip))
    log = await past_incidents(store, tenant, ip)
    outs = await decisions(store, tenant, ip)
    rules = [] if "rules" in without else rules
    state = None if "state" in without else state
    outs = [] if "outcomes" in without else outs
    log = f"No past incidents mention {ip}." if "log" in without else log
    if not rules and state is None and not outs and log.startswith("No past"):
        return f"No memory mentions {ip}."
    parts = ["RULES (lessons curated from past incidents; each cites its sources):\n"
             + ("\n".join(f"- [{r.key}] {r.value['text']} (from {len(r.value['sources'])} incident(s))"
                          for r in rules[:RULES_SHOWN]) or "- none")]
    if state:
        s = state.value
        line = (f"{ip}: triaged {s.get('times_triaged', 0)} time(s), last {s.get('last_triaged', '-')}; "
                f"last {s.get('last_techniques', 'TECHNIQUES: ?')}")
        if "sweep_severity" in s:
            line += f"; sweep: [{s['sweep_severity']}] {s['sweep_summary']}"
        parts.append(f"STATE (current picture from the latest runs):\n{line}")
    else:
        parts.append(f"STATE (current picture from the latest runs):\n{ip}: none")
    parts.append("OUTCOMES (analyst decisions at the approval gate on blocking this IP, recorded by code; newest "
                 "first):\n"
                 + ("\n".join(f"- {o.value['decided_at'][:10]} block {o.value['decision']}"
                              + (f": \"{o.value['note']}\"" if o.value["note"] else " (no note)")
                              for o in outs[:RULES_SHOWN]) or "- none"))
    parts.append(f"LOG (past reports, evidence from earlier runs; confirm everything in today's logs):\n{log}")
    return "\n\n".join(parts)


def split_memory(without: frozenset[str] = frozenset()) -> Memory:
    """05b's memory; `without` hides stores from the lookup only (the ablation), so the prompt and writers stay 05b's."""
    assert without <= set(STORES), without

    @tool("search_past_incidents")  # 05's name: the triage prompt and the grounding check refer to it
    async def search_memory(ip: str, runtime: ToolRuntime[Context]) -> str:
        """Look up what memory holds about an IP address: team rules, its current state, and past incident reports.

        Call it once you know the alert's source IP. Rules are lessons from earlier incidents; state and past reports
        are context, not evidence: confirm everything in today's logs, and search ATT&CK yourself before naming a
        technique, even one a past report mapped.
        """
        if runtime.store is None:
            return "Incident memory is not configured for this run."
        return await memory_view(runtime.store, tenant_of(runtime), ip, without)

    async def exempt(store: BaseStore, tenant: str, incidents: list) -> dict[str, str]:
        return {} if "outcomes" in without else await exemptions(store, tenant, incidents)

    return Memory(search_memory, remember_split, record_outcomes, f"{SYSTEM}\n{DECISIONS}", SWEEP_DECISIONS, exempt)


SPLIT = split_memory()
search_memory = SPLIT.tool


if __name__ == "__main__":
    import asyncio

    if "--run" in sys.argv:
        from pipeline import main
        asyncio.run(main(memory=SPLIT))
        sys.exit()

    from langchain_core.messages import AIMessage
    from langgraph.store.memory import InMemoryStore

    from correlate import Incident

    async def selfcheck():
        store, tenant = InMemoryStore(), "t1"
        report = "198.51.100.7 logged in as postgres on db01, then ran sudo curl.\nTECHNIQUES: T1110.001, T1078"
        triaged = [{"alert": "SIEM alert: 198.51.100.7 on db01", "messages": [AIMessage(report)]}]
        sweep = [Incident(ip="198.51.100.7", host="db01", summary="2 failed logins then success at 03:05Z",
                          severity="HIGH")]
        assert await memory_view(store, tenant, "198.51.100.7") == "No memory mentions 198.51.100.7."
        saved = await remember_split(store, tenant, triaged, sweep, [], "2026-12-01T12:00:00+00:00")
        await remember_split(store, tenant, triaged, [], [], "2026-12-02T12:00:00+00:00")
        s = (await store.aget(state_ns(tenant), "198-51-100-7")).value
        assert s["last_triaged"] == "2026-12-02T12:00:00+00:00", s  # the run's clock, not the wall clock
        assert s["times_triaged"] == 2 and s["sweep_severity"] == "HIGH" and s["last_techniques"].endswith("T1078"), s
        log = await store.asearch(namespace(tenant, "198.51.100.7"))
        assert list(saved) == ["198.51.100.7"] and saved["198.51.100.7"][0] in {i.key for i in log}, saved
        assert len(log) == 2  # append-only: two batches, two records; state has one
        src = [log[0].key]
        for args, why in [(("x" * (RULE_MAX + 1), src), "characters"), (("ok", []), "cite"),
                          (("ok", ["nope"]), "not in the log"), (("ok", src, ["web01"]), "IPv4")]:
            try:
                await put_rule(store, tenant, *args)
                raise AssertionError(f"accepted: {args}")
            except RuleRejected as e:
                assert why in str(e), e
        prompt = "Write a technique ID only if search_mitre_attack returned it in this investigation."
        try:
            await put_rule(store, tenant, "Write a technique ID only if search_mitre_attack returned it in this "
                                          "investigation, always.", src, prompts=[prompt])
            raise AssertionError("accepted prompt text")
        except RuleRejected as e:
            assert "prompt text" in str(e)
        rid = await put_rule(store, tenant, "198.51.100.7   compromised db01 before: treat its logins as hostile.",
                             src, ["198.51.100.7"])
        await put_rule(store, tenant, "Deploy logins from 10.0.4.12 are routine.", src)  # no ips: every lookup
        view = await memory_view(store, tenant, "198.51.100.7")
        assert view.index("RULES") < view.index("STATE") < view.index("LOG"), view
        assert f"[{rid}] 198.51.100.7 compromised db01 before" in view and "routine" in view  # whitespace folded
        assert "triaged 2 time(s)" in view and "sweep: [HIGH]" in view and "2 past incident(s)" in view, view
        no_log = await memory_view(store, tenant, "198.51.100.7", frozenset({"log"}))  # ablation: only LOG empties
        assert "No past incidents mention" in no_log and "triaged 2 time(s)" in no_log and f"[{rid}]" in no_log
        other = await memory_view(store, tenant, "203.0.113.45")
        assert "routine" in other and "compromised" not in other and "203.0.113.45: none" in other, other
        assert "OUTCOMES" in other and "- none" in other.split("OUTCOMES")[1]
        tenant = "t2"  # fresh tenant: t1's global rule would match every IP
        assert await memory_view(store, tenant, "192.0.2.88") == "No memory mentions 192.0.2.88."
        dec = [{"ip": "192.0.2.88", "host": "web01", "reason": "[HIGH] web01: 404 probes", "decision": "rejected",
                "note": "pentest vendor's scanner"}]
        await record_outcomes(store, tenant, dec, "b1", "2026-12-03T12:00:00+00:00")
        await record_outcomes(store, tenant, dec, "b1", "2026-12-03T12:00:00+00:00")  # node rerun: overwritten
        await record_outcomes(store, tenant, [{**dec[0], "decision": "approved", "note": ""}], "b2",
                              "2026-12-03T12:00:00+00:00")  # same simulated time: recorded_at orders it
        await record_outcomes(store, tenant, [{**dec[0], "decision": "unanswered", "note": ""}], "b3",
                              "2026-12-09T12:00:00+00:00")  # newest, but no answer: never shown
        view = await memory_view(store, tenant, "192.0.2.88")  # outcomes alone make the IP known
        lines = view.split("OUTCOMES")[1].split("LOG")[0].strip().splitlines()[1:]
        assert len(lines) == 2 and "approved (no note)" in lines[0] and 'rejected: "pentest vendor' in lines[1], lines
        assert view.index("STATE") < view.index("OUTCOMES") < view.index("LOG")
        assert lines[0].startswith("- 2026-12-03 ") and "unanswered" not in view, lines  # simulated date, no unanswered
        await record_outcomes(store, tenant, [{**dec[0], "ip": "192.0.2.99", "decision": "unanswered"}], "b3",
                              "2026-12-09T12:00:00+00:00")
        assert await memory_view(store, tenant, "192.0.2.99") == "No memory mentions 192.0.2.99."  # nothing learned
        # a note is data: prompt wording in it is cut before it's stored; the record keeps its log sources
        leak = {**dec[0], "ip": "192.0.2.77", "sources": ["r2", "r1"],
                "note": "reject: " + DECISIONS.split("\n")[2] + " ok"}
        await record_outcomes(store, tenant, [leak], "b4", "2026-12-10T12:00:00+00:00", [SYSTEM])
        (rec,) = await store.asearch(outcomes_ns(tenant, "192.0.2.77"))
        assert rec.value["scrubbed"] == 1 and "[prompt text removed]" in rec.value["note"], rec.value
        assert rec.value["sources"] == ["r1", "r2"], rec.value
        assert REJECTED_OUTCOME.findall(view) == ["pentest vendor's scanner"]  # agent.py's check parses this format
        # ablation: a hidden store reads as empty, the others are untouched; hiding the only one makes the IP unknown
        no_out = await memory_view(store, tenant, "192.0.2.88", frozenset({"outcomes"}))
        assert no_out == "No memory mentions 192.0.2.88.", no_out  # it had only outcomes
        assert await memory_view(store, tenant, "192.0.2.88", frozenset({"log", "state"})) == view
        # exemptions (item 6): the sweep's quote counts only if it matches the IP's newest decision, a rejection
        t3 = "t3"
        rej = {"ip": "203.0.113.200", "host": "web01", "reason": "x", "decision": "rejected",
               "note": "authorized scanner, our pentest vendor", "sources": []}
        await record_outcomes(store, t3, [rej], "b1", "2026-12-01T12:00:00+00:00")
        inc = lambda ip, q: Incident(ip=ip, host="web01", summary="5 failed logins", severity="HIGH", analyst_decision=q)
        ok = inc("203.0.113.200", "Authorized scanner,  our pentest vendor")
        assert await exemptions(store, t3, [ok]) == {"203.0.113.200": rej["note"]}
        assert await exemptions(store, t3, [inc("203.0.113.200", "our pentest vendor")]) == {}  # partial quote
        assert await exemptions(store, t3, [inc("203.0.113.201", rej["note"])]) == {}  # a neighbour's decision
        assert await exemptions(store, t3, [inc("203.0.113.200", "")]) == {}
        assert await split_memory(frozenset({"outcomes"})).exempt(store, t3, [ok]) == {}  # ablation: none
        await record_outcomes(store, t3, [{**rej, "decision": "approved", "note": "contract ended"}], "b2",
                              "2026-12-13T12:00:00+00:00")
        assert await exemptions(store, t3, [ok]) == {}  # a later approval ends it
        assert SPLIT.sweep == SWEEP_DECISIONS and SPLIT.exempt is not None
        assert SPLIT.system.startswith(SYSTEM) and "Analyst decision:" in SPLIT.system
        assert search_memory.name == "search_past_incidents"
        print("ok")

    asyncio.run(selfcheck())
