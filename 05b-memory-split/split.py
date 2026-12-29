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
    facts  (tenant, "rules")         -> "fact:<range>" -> record  Week 9 item 7 (L4), in the rules namespace: a lesson
           about an IP range, proposed by a model after the gate (learn_facts), cited to outcome ids, checked by
           put_fact, trusted only after >=2 independent outcomes and the analyst's yes, ended by an approval inside its
           range or by its expiry. Versioned (history), rollback_fact restores the previous version.

The triage agent keeps 05's tool name, search_past_incidents, so 05's prompt (the History line) and grounding (IDs on a
History line count if this tool returned them) work unchanged; only what the lookup returns differs: three labelled
sections, rules first.

Policy (Week 9 item 7) turns L4 on and sets the bad-feedback defences for per-IP exemptions: `rejections` (an IP's
rejection exempts it only after this many, in different batches, since its last approval) and `note_days` (a rejection
older than this no longer exempts). Code applies them in the lookup, the triage check and the sweep's holds alike.

Run:        uv run python 05b-memory-split/split.py --run    (05's demo alerts, memory in Postgres; model calls)
Self-check: uv run python 05b-memory-split/split.py
"""
import ipaddress
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import takewhile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "05-multi-agent"))

from langchain.chat_models import init_chat_model  # noqa: E402
from langchain.tools import ToolRuntime, tool  # noqa: E402
from langgraph.store.base import BaseStore  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from agent import DECISION_LINE, FACT_LINE, MODEL, REDACTED, REJECTED_OUTCOME, SYSTEM, UNVERIFIED, norm  # noqa: E402
from memory import (IPV4, TECHNIQUES_LINE, WITHHELD, Context, Facts, Memory, alert_ips, clock,  # noqa: E402
                    namespace, past_incidents, remember, scrub, tenant_of)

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

# L4 (item 7): trusted facts cover a whole range. Triage may rely on one the way it relies on a decision; code checks
# the line names a fact the lookup listed for the alert's IP (agent.unsourced_decisions). The sweep doesn't read
# memory since item 8: code looks up what covers each incident (coverage) and asks the sweep one question about it
FACTS_RULE = """Team facts: search_past_incidents may list FACTS about IP ranges, learned from several analyst decisions
and promoted by an analyst; code records them. A fact covers every IP in its range, including ones never seen before.
If one covers the alert's IP and today's log shows only the activity it describes, add the line
`Fact <range>: "<the fact, quoted exactly>"`, map nothing, and end with `TECHNIQUES: none`. If today's log shows more
than the fact describes (for example a successful login, or commands run), map that activity as usual and say the fact
doesn't cover it."""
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
        key = await remember(store, tenant, t["alert"], report, ips, [*prompts, DECISIONS, FACTS_RULE], now)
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
            note, scrubbed = scrub(o.get("note", ""), [*prompts, DECISIONS, FACTS_RULE])
            await store.aput(outcomes_ns(tenant, o["ip"]), batch, {
                **o, "note": note, "scrubbed": scrubbed, "sources": sorted(o.get("sources", [])), "batch": batch,
                "decided_at": now, "recorded_at": datetime.now(UTC).isoformat()})


def checked_text(text: str, prompts: list[str]) -> str:
    """A rule's or fact's text, whitespace folded, after the checks every lesson gets."""
    text = " ".join(text.split())
    if not text or len(text) > RULE_MAX:
        raise RuleRejected(f"a rule is 1-{RULE_MAX} characters, got {len(text)}")
    if scrub(text, list(prompts))[1]:  # village lesson 7: shared rule lines were restated operating instructions
        raise RuleRejected("the rule restates prompt text; rules hold lessons from incidents, not instructions")
    return text


async def put_rule(store: BaseStore, tenant: str, text: str, sources: list[str], ips: list[str] = (),
                   prompts: list[str] = (), rule_id: str | None = None, now: str | None = None) -> str:
    """Write one rule after code checks it; returns its id. `sources`: log record ids the rule is learned from."""
    text = checked_text(text, prompts)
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


# --- L4 (Week 9 item 7): facts about IP ranges, learned from outcomes ------------------------------------------------
FACT_PREFIXES = range(24, 32)  # a fact generalizes: /24 at the widest, 2+ IPs (/31) at the narrowest; one IP's lesson
FACT_MAX_DAYS = 90             # is its own decision
CONFIRM_DAYS = 4  # item 8: a fact holds blocks back only if the analyst confirmed it within this many days
NOTE_DAYS = 3  # the expiry defence. Not 7: the wrong rejection returns 4-6 days later in every stream order


@dataclass(frozen=True)
class Policy:
    """What 05b's memory does with outcomes. Default: L3 with two rejections to exempt an IP (item 6 measured one)."""
    l4: bool = False  # facts: the FACTS lookup section, the gate's promotion question, the learn node
    # bad-feedback defence: rejections (in different batches, since the last approval) to exempt. 2 since item 7b: in
    # item 7 it stopped the wrong rejection (0/200 attacks not offered) for fewer questions than note expiry
    rejections: int = 2
    note_days: int | None = None  # bad-feedback defence: a rejection older than this no longer exempts its IP


def shift(now: str, days: int) -> str:
    return (datetime.fromisoformat(now) + timedelta(days=days)).isoformat(timespec="seconds")


def outcome_id(ip: str, batch: str) -> str:
    return f"{ip}#{batch}"


def in_range(ip: str, scope: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(scope)
    except ValueError:
        return False


async def outcome_of(store: BaseStore, tenant: str, oid: str):
    ip, _, batch = oid.partition("#")
    return await store.aget(outcomes_ns(tenant, ip), batch) if IPV4.fullmatch(ip) and batch else None


async def newest_note(store: BaseStore, tenant: str, sources: list[str]) -> str:
    """The newest cited rejection's note, verbatim (already scrubbed when recorded): shown beside the fact's text, so
    the behaviour the analyst excused reaches triage and the sweep even when the learner's summary drops it
    (2026-12-29 stream2b: "with a broken credential" lost, a covered partner alert judged beyond the fact)."""
    outs = [o for oid in sources if (o := await outcome_of(store, tenant, oid))]
    return max(outs, key=lambda o: o.value["recorded_at"]).value["note"] if outs else ""


def fact_text(value: dict) -> str:
    """A fact's text as triage and the sweep see it: the learner's sentence, then the analyst's own words."""
    return value["text"] + (f' (newest analyst note: "{value["note"]}")' if value.get("note") else "")


async def new_version(store: BaseStore, tenant: str, item, now: str, change: str, **fields) -> None:
    """Every change to a fact is a new version; the previous one goes into its history (rollback_fact)."""
    old = item.value
    await store.aput(rules_ns(tenant), item.key, {
        **old, **fields, "version": old["version"] + 1, "change": change, "updated_at": now,
        "history": [*old["history"], {k: v for k, v in old.items() if k != "history"}]})


async def rollback_fact(store: BaseStore, tenant: str, key: str) -> None:
    item = await store.aget(rules_ns(tenant), key)
    if item is None or not item.value.get("history"):
        raise RuleRejected(f"{key} has no earlier version")
    *rest, previous = item.value["history"]
    await store.aput(rules_ns(tenant), key, {**previous, "history": rest})


async def put_fact(store: BaseStore, tenant: str, text: str, scope: str, sources: list[str], days: int, now: str,
                   prompts: list[str] = ()) -> str:
    """Propose a fact about an IP range, or support an existing one with more outcomes; returns its id.

    Code checks every write: the text (as put_rule), the range, the expiry, and each cited outcome: recorded, a
    rejection with a note (only those say activity is authorized), for an IP inside the range. A new fact is a
    candidate: only the analyst's yes at the gate makes it trusted (apply_fact_decisions). Support adds sources and
    keeps the text and expiry; a revoked or declined range isn't relearned from the same old decisions."""
    text = checked_text(text, prompts)
    try:
        net = ipaddress.IPv4Network(scope)  # strict: host bits must be zero, so one range has one spelling
    except ValueError:
        raise RuleRejected(f"not an IPv4 range in CIDR form: {scope!r}") from None
    if net.prefixlen not in FACT_PREFIXES:
        raise RuleRejected(f"a fact covers a /{FACT_PREFIXES[0]} to /{FACT_PREFIXES[-1]} range, got /{net.prefixlen}")
    if not 1 <= days <= FACT_MAX_DAYS:
        raise RuleRejected(f"a fact expires in 1-{FACT_MAX_DAYS} days, got {days}")
    if not sources:
        raise RuleRejected("a fact must cite the analyst outcomes it was learned from")
    for oid in sources:
        o = await outcome_of(store, tenant, oid)
        if o is None:
            raise RuleRejected(f"cited outcome not recorded: {oid}")
        if o.value["decision"] != "rejected" or not o.value["note"]:
            raise RuleRejected(f"{oid} is not a rejection with a note")
        if not in_range(o.value["ip"], str(net)):
            raise RuleRejected(f"{oid}: {o.value['ip']} is outside {net}")
    key = f"fact:{net}"
    item = await store.aget(rules_ns(tenant), key)
    if item is None:
        await store.aput(rules_ns(tenant), key, {
            "text": text, "scope": str(net), "sources": sorted(set(sources)), "status": "candidate",
            "note": await newest_note(store, tenant, sources),
            "expires": shift(now, days), "created_at": now, "updated_at": now, "version": 1, "change": "proposed",
            "history": []})
    elif item.value["status"] in ("revoked", "declined"):
        raise RuleRejected(f"{key} was {item.value['status']}; it isn't relearned from earlier decisions")
    elif not set(sources) <= set(item.value["sources"]):
        merged = sorted(set(item.value["sources"]) | set(sources))
        await new_version(store, tenant, item, now, "supported", sources=merged,
                          note=await newest_note(store, tenant, merged))
    return key


def independent(sources: list[str]) -> bool:
    """>=2 outcomes from different IPs and different batches: one decision, or one batch's, can't make a fact."""
    pairs = [(ip, batch) for ip, _, batch in (s.partition("#") for s in sources)]
    return any(a[0] != b[0] and a[1] != b[1] for a in pairs for b in pairs)


async def all_facts(store: BaseStore, tenant: str) -> list:
    return [r for r in await store.asearch(rules_ns(tenant), limit=1000) if "scope" in r.value]


async def contradiction(store: BaseStore, tenant: str, fact: dict) -> str:
    """When an analyst first approved blocking an IP inside the fact's range after the fact's first source (its
    recorded_at), or "": the range isn't, or is no longer, all authorized. An approval the analyst scoped to "this IP
    only" (gate.scope_of) doesn't count. Ordered by recorded_at (wall clock), which follows the gate's real order."""
    firsts = [o.value["recorded_at"] for s in fact["sources"] if (o := await outcome_of(store, tenant, s))]
    since = min(firsts, default="")
    return min((o.value["recorded_at"] for o in await store.asearch((tenant, "outcomes"), limit=10_000)
                if o.value["decision"] == "approved" and o.value.get("recorded_at", "") > since
                and o.value.get("scope") != "ip" and in_range(o.value["ip"], fact["scope"])), default="")


async def contradicted(store: BaseStore, tenant: str, fact: dict) -> bool:
    return bool(await contradiction(store, tenant, fact))


async def notes_ended(store: BaseStore, tenant: str, ip: str) -> tuple[str, str]:
    """(recorded_at, range): the IP's rejections recorded before this no longer exempt it, because a fact covering it
    was revoked; ("", "") if none was. Derived at read time from the fact's status and the outcomes, never written:
    rollback_fact (a mistaken revocation undone) brings the per-IP notes back with the fact."""
    # The analyst's "no longer valid" cut-off wins: a later approval in range must not move it and erase newer rejections.
    ended = [(f.value.get("ended_before") or await contradiction(store, tenant, f.value) or "", f.value["scope"])
             for f in await all_facts(store, tenant)
             if f.value["status"] == "revoked" and in_range(ip, f.value["scope"])]
    return max(ended, default=("", ""))


async def range_facts(store: BaseStore, tenant: str, now: str) -> list[dict]:
    """Trusted, unexpired facts ({id, scope}): the gate asks an approval inside one how much it ends."""
    return [{"id": f.key, "scope": f.value["scope"]} for f in await all_facts(store, tenant)
            if f.value["status"] == "trusted" and f.value["expires"] > now]


async def trusted_facts(store: BaseStore, tenant: str, ip: str, now: str) -> list:
    """Trusted, unexpired facts whose range covers the IP: what the lookup lists and the sweep may hold back by.
    None if the IP's newest decision is an approval: an analyst's word on this IP beats a lesson about its range
    (that's how "this IP only" carves an IP out of a fact that stays trusted)."""
    outs = await decisions(store, tenant, ip)
    if outs and outs[0].value["decision"] == "approved":
        return []
    return [f for f in await all_facts(store, tenant)
            if f.value["status"] == "trusted" and f.value["expires"] > now and in_range(ip, f.value["scope"])]


async def promotable(store: BaseStore, tenant: str, now: str) -> list[dict]:
    """Candidates the gate asks the analyst to promote: >=2 independent outcomes, unexpired, not contradicted."""
    return [{"id": f.key, "scope": f.value["scope"], "text": f.value["text"], "sources": f.value["sources"]}
            for f in await all_facts(store, tenant)
            if f.value["status"] == "candidate" and independent(f.value["sources"]) and f.value["expires"] > now
            and not await contradicted(store, tenant, f.value)]


async def apply_fact_decisions(store: BaseStore, tenant: str, decided: list[dict], now: str) -> list[str]:
    """The gate's answers on promotion, then revocations: an analyst approval on any IP inside a trusted fact's range
    ends the fact, so one approval unlearns the whole range. Runs after record_outcomes, so this batch's approvals
    count. Expiry needs no write: lookups skip expired facts."""
    actions = []
    for d in decided:
        item = await store.aget(rules_ns(tenant), d["id"])
        if d.get("kind") == "valid":  # item 8: "is this fact still valid?"; no answer changes nothing
            if item and item.value["status"] == "trusted" and d["decision"] == "approved":
                await new_version(store, tenant, item, now, "confirmed", confirmed_at=now, analyst_note=d["note"])
                actions.append(f"Fact {item.value['scope']} confirmed by the analyst")
            elif item and item.value["status"] == "trusted" and d["decision"] == "declined":
                # ended_before: wall clock, like recorded_at, so notes_ended ends the rejections under it
                await new_version(store, tenant, item, now, "revoked", status="revoked", analyst_note=d["note"],
                                  ended_before=datetime.now(UTC).isoformat())
                actions.append(f"Fact {item.value['scope']} revoked by the analyst; earlier rejections inside it no "
                               "longer exempt their IPs")
            continue
        if item and item.value["status"] == "candidate" and d["decision"] != "unanswered":
            status = "trusted" if d["decision"] == "approved" else "declined"
            await new_version(store, tenant, item, now, status, status=status, analyst_note=d["note"],
                              confirmed_at=now)
            actions.append(f"Fact {item.value['scope']} {status} by the analyst")
    for f in await all_facts(store, tenant):
        if f.value["status"] == "trusted" and await contradicted(store, tenant, f.value):
            await new_version(store, tenant, f, now, "revoked", status="revoked")
            actions.append(f"Fact {f.value['scope']} revoked: an analyst approved a block inside its range; "
                           "earlier rejections inside it no longer exempt their IPs")
    return actions


class Proposal(BaseModel):
    scope: str = Field(description="the IPv4 range in CIDR form, /24 to /31, e.g. 203.0.113.192/28")
    text: str = Field(description="the fact in one sentence: who the range is and which activity from it is authorized")
    outcomes: list[str] = Field(description="ids of the decisions it is learned from, as listed: o1, o2, ...")
    days: int = Field(description=f"how long it should hold before it must be relearned, 1-{FACT_MAX_DAYS} days")


class Proposals(BaseModel):
    facts: list[Proposal] = Field(default_factory=list, description="new facts, or existing ones with new decisions")


LEARN_SYSTEM = """You keep a SOC team's facts about IP ranges, learned from analyst decisions at the block-approval
gate. You get the current rejected decisions with the analyst's notes, and the facts so far. Propose a fact only when
notes say that activity from a range is authorized (for example a vendor's scanner) and the notes name or imply the
range; use the range a note names. A fact covers a range (/24 to /31), never a single IP: a decision about one IP stays
that IP's decision. To support an existing fact with new decisions, propose it again with the same range and the new
ids. Cite only decisions whose IP is inside the range. Never propose a fact that covers attackers or IPs the notes
don't speak for. An empty list is a fine answer."""


async def current_rejections(store: BaseStore, tenant: str) -> list:
    """Each IP's rejections with notes since its newest approval, newest first: the evidence a fact may cite."""
    ips = sorted({o.value["ip"] for o in await store.asearch((tenant, "outcomes"), limit=10_000)})
    out = []
    for ip in ips:  # rejections a revoked fact ended aren't evidence either
        ended, _ = await notes_ended(store, tenant, ip)
        out += [o for o in takewhile(lambda o: o.value["decision"] == "rejected", await decisions(store, tenant, ip))
                if o.value["note"] and o.value["recorded_at"] > ended]
    return out


async def learn_facts(store: BaseStore, tenant: str, outcomes: list[dict], now: str, prompts: list[str] = (),
                      model=None) -> list[str]:
    """The learn node (after the gate): one model call proposes facts from the decisions; put_fact checks each one.
    No call when this batch has no rejection with a note: nothing new to learn from."""
    if not any(o["decision"] == "rejected" and o["note"] for o in outcomes):
        return []
    evidence = await current_rejections(store, tenant)
    labels = {f"o{i}": outcome_id(o.value["ip"], o.value["batch"]) for i, o in enumerate(evidence, 1)}
    by_id = {v: k for k, v in labels.items()}
    facts = await all_facts(store, tenant)
    text = ("Decisions (rejected blocks with the analyst's note; each IP's since its last approval):\n"
            + "\n".join(f"{k} {o.value['decided_at'][:10]} {o.value['ip']}: \"{o.value['note']}\""
                         for k, o in zip(labels, evidence))
            + "\n\nFacts so far:\n" + ("\n".join(
                f"{f.value['scope']} [{f.value['status']}] cites "
                f"{', '.join(by_id.get(s, 'an older decision') for s in f.value['sources'])}: {f.value['text']}"
                for f in facts) or "none"))
    model = model or init_chat_model(MODEL, model_provider="anthropic").with_structured_output(Proposals)
    got = await model.ainvoke([{"role": "system", "content": LEARN_SYSTEM}, {"role": "user", "content": text}])
    actions = []
    for p in got.facts:
        try:
            unknown = [x for x in p.outcomes if x not in labels]
            if unknown:
                raise RuleRejected(f"not a listed decision: {unknown}")
            before = {f.key: f.value["version"] for f in facts}
            key = await put_fact(store, tenant, p.text, p.scope, [labels[x] for x in p.outcomes], p.days, now,
                                 [*prompts, DECISIONS, FACTS_RULE, LEARN_SYSTEM])
            actions.append(f"Fact {p.scope} " + ("proposed" if key not in before else "supported"))
        except RuleRejected as e:  # the model's proposal, refused by code: kept as an action, so it's countable
            actions.append(f"Fact refused ({p.scope}): {e}")
    return actions


FACTS = Facts(promotable, apply_fact_decisions, learn_facts, range_facts)
STORES = ("rules", "state", "outcomes", "log")


async def decisions(store: BaseStore, tenant: str, ip: str) -> list:
    """The analyst's decisions on blocking this IP, newest first. No answer is not a decision: never shown or learned."""
    items = await store.asearch(outcomes_ns(tenant, ip), limit=1000) if IPV4.fullmatch(ip) else []
    return sorted((o for o in items if o.value["decision"] != "unanswered"),
                  key=lambda o: (o.value["decided_at"], o.value.get("recorded_at", "")), reverse=True)


def exemption(outs: list, now: str, policy: Policy = Policy(), ended: tuple[str, str] = ("", "")) \
        -> tuple[object | None, str]:
    """The IP's newest decision if it exempts the IP (a rejection with a note, and the policy's defences hold), else
    None, with why not when a defence or a revoked fact (`ended`, from notes_ended) is what stopped it."""
    if not outs or outs[0].value["decision"] != "rejected" or not outs[0].value["note"]:
        return None, ""
    if outs[0].value["recorded_at"] <= ended[0]:
        return None, f"ended: fact {ended[1]} was revoked"
    run = [o for o in takewhile(lambda o: o.value["decision"] == "rejected", outs)
           if o.value["note"] and o.value["recorded_at"] > ended[0]]
    if len(run) < policy.rejections:
        return None, f"{len(run)} decision(s), {policy.rejections} needed"
    if policy.note_days and datetime.fromisoformat(now) - datetime.fromisoformat(outs[0].value["decided_at"]) \
            > timedelta(days=policy.note_days):
        return None, f"older than {policy.note_days} days"
    return outs[0], ""


def confirmed_at(fact) -> str:
    return fact.value.get("confirmed_at") or fact.value["updated_at"]  # facts promoted before item 8: the promotion


def stale(fact, now: str) -> bool:
    return datetime.fromisoformat(now) - datetime.fromisoformat(confirmed_at(fact)) > timedelta(days=CONFIRM_DAYS)


async def coverage(store: BaseStore, tenant: str, ips: list[str], now: str | None = None, policy: Policy = Policy(),
                   notes: bool = True, facts: bool = True) -> tuple[dict[str, dict], list[dict]]:
    """Item 8: what covers each IP, looked up by code, not quoted by the sweep. A trusted fact the analyst confirmed
    within CONFIRM_DAYS (L4), else the IP's newest decision if it exempts the IP under the policy.
    Returns ({ip: {"by", "id", "text"}}, stale facts): a fact due for confirmation holds nothing until the analyst
    answers, and is returned so the gate asks. `notes`/`facts`: off for the one-store ablation."""
    cover, due, now = {}, {}, now or wall_clock()
    for ip in ips:
        found = await trusted_facts(store, tenant, ip, now) if policy.l4 and facts else []
        due |= {f.key: {"id": f.key, "scope": f.value["scope"], "text": f.value["text"],
                        "confirmed": confirmed_at(f)[:10]} for f in found if stale(f, now)}
        if fresh := [f for f in found if not stale(f, now)]:
            cover[ip] = {"by": "fact", "id": fresh[0].key,
                         "text": f"Fact {fresh[0].value['scope']}: {fact_text(fresh[0].value)}"}
            continue
        # a covering fact due for reconfirmation holds nothing, and its notes don't stand in for it: proposed until
        # the analyst answers (2026-12-29: otherwise an unconfirmed range is still held, through its per-IP notes)
        if found or not notes:
            continue
        ended = await notes_ended(store, tenant, ip) if policy.l4 else ("", "")
        newest, _ = exemption(await decisions(store, tenant, ip), now, policy, ended)
        if newest:
            cover[ip] = {"by": "note", "id": outcome_id(ip, newest.value["batch"]), "text": newest.value["note"]}
    return cover, list(due.values())


def shingles(text: str, n: int = 4) -> set[str]:
    words = norm(text).replace('"', " ").split()
    return {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}


def citer(notes: list[str]):
    """A test for text that cites an analyst decision, note or fact: what memory_view withholds when nothing exempts
    the IP. Errs towards withholding: a withheld excerpt costs some context, a leaked note a wrong exemption."""
    marks = set().union(*map(shingles, notes)) if notes else set()

    def cites(text: str) -> bool:
        # a cut citation (REDACTED) or an unverified closing line: the report relied on a decision code couldn't
        # verify (2026-12-29 review: 8 of 124 item 7 excerpts stating an authorization got past the other tests)
        return bool(DECISION_LINE.search(text) or FACT_LINE.search(text) or "analyst" in text.lower()
                    or REDACTED in text or UNVERIFIED in text or marks & shingles(text))
    return cites


async def memory_view(store: BaseStore, tenant: str, ip: str, without: frozenset[str] = frozenset(),
                      now: str | None = None, policy: Policy = Policy()) -> str:
    """What a lookup returns: (L4) trusted facts covering the IP, rules for this IP or for every IP, the IP's state,
    outcomes, then 05's log excerpts. `now`: the run's clock (fact expiry, note age).

    `without` hides stores from the lookup (Week 9's one-store ablation): they're still written, but read as empty."""
    now = now or wall_clock()
    rules = [r for r in await store.asearch(rules_ns(tenant), limit=1000)
             if "scope" not in r.value and (not r.value["ips"] or ip in r.value["ips"])]
    facts = [] if "rules" in without or not policy.l4 else await trusted_facts(store, tenant, ip, now)
    rules.sort(key=lambda r: r.value["updated_at"], reverse=True)
    state = await store.aget(state_ns(tenant), ip_key(ip))
    outs = await decisions(store, tenant, ip)
    # item 7b: with no current exemption, every note is hidden; past reports and the sweep summary that cite one (a
    # decision or fact line, the analyst, or 4 words of a note in a row) show only their date and TECHNIQUES line
    ended = await notes_ended(store, tenant, ip) if policy.l4 else ("", "")
    exempting, why = exemption(outs, now, policy, ended)
    cites = None if exempting else citer([o.value["note"] for o in outs if o.value["decision"] == "rejected"])
    log = await past_incidents(store, tenant, ip, cites)
    rules = [] if "rules" in without else rules
    state = None if "state" in without else state
    outs = [] if "outcomes" in without else outs
    log = f"No past incidents mention {ip}." if "log" in without else log
    if not facts and not rules and state is None and not outs and log.startswith("No past"):
        return f"No memory mentions {ip}."
    # item 7b: a rejection's note is shown only on the one decision that exempts the IP. Every other rejection says
    # why not, without its text: 2026-12-28, reports quoted ended or stopped notes, which grounding then had to cut
    run = set(map(id, takewhile(lambda o: o.value["decision"] == "rejected", outs)))

    def outcome_line(o) -> str:
        head = f"- {o.value['decided_at'][:10]} block {o.value['decision']}"
        if not o.value["note"]:
            return head + " (no note)"
        if o.value["decision"] == "approved" or o is exempting:
            return head + f": \"{o.value['note']}\""
        reason = (f"ended: fact {ended[1]} was revoked" if o.value["recorded_at"] <= ended[0] else
                  why if id(o) in run and o is outs[0] else
                  "an earlier decision" if id(o) in run and exempting else
                  why if id(o) in run else "a later approval")
        return head + f", not an exemption ({reason}); note hidden"
    parts = [] if not policy.l4 else [
        "FACTS (about IP ranges: learned from several analyst decisions, promoted by an analyst, recorded by code):\n"
        + ("\n".join(f"- Fact {f.value['scope']} (trusted until {f.value['expires'][:10]}): {fact_text(f.value)}"
                     for f in facts) or "- none")]
    parts += ["RULES (lessons curated from past incidents; each cites its sources):\n"
             + ("\n".join(f"- [{r.key}] {r.value['text']} (from {len(r.value['sources'])} incident(s))"
                          for r in rules[:RULES_SHOWN]) or "- none")]
    if state:
        s = state.value
        line = (f"{ip}: triaged {s.get('times_triaged', 0)} time(s), last {s.get('last_triaged', '-')}; "
                f"last {s.get('last_techniques', 'TECHNIQUES: ?')}")
        if "sweep_severity" in s:
            summary = "(summary withheld: it cites an analyst decision)" if cites and cites(s["sweep_summary"]) \
                else s["sweep_summary"]
            line += f"; sweep: [{s['sweep_severity']}] {summary}"
        parts.append(f"STATE (current picture from the latest runs):\n{line}")
    else:
        parts.append(f"STATE (current picture from the latest runs):\n{ip}: none")
    parts.append("OUTCOMES (analyst decisions at the approval gate on blocking this IP, recorded by code; newest "
                 "first):\n"
                 + ("\n".join(map(outcome_line, outs[:RULES_SHOWN])) or "- none"))
    parts.append(f"LOG (past reports, evidence from earlier runs; confirm everything in today's logs):\n{log}")
    return "\n\n".join(parts)


def split_memory(without: frozenset[str] = frozenset(), policy: Policy = Policy()) -> Memory:
    """05b's memory; `without` hides stores from the lookup only (the ablation), so the prompt and writers stay 05b's.
    `policy`: L4 facts and the bad-feedback defences (Week 9 item 7); the default is 05b as item 6 measured it."""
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
        return await memory_view(runtime.store, tenant_of(runtime), ip, without, clock(runtime), policy)

    async def cover(store: BaseStore, tenant: str, ips: list[str], now: str) -> tuple[dict[str, dict], list[dict]]:
        return await coverage(store, tenant, ips, now, policy, "outcomes" not in without, "rules" not in without)

    if not policy.l4:
        return Memory(search_memory, remember_split, record_outcomes, f"{SYSTEM}\n{DECISIONS}", cover=cover)
    return Memory(search_memory, remember_split, record_outcomes, f"{SYSTEM}\n{DECISIONS}\n{FACTS_RULE}",
                  cover=cover, facts=FACTS)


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
        # item 7b: a rejection a later approval ended says so, without its note's text
        assert len(lines) == 2 and "approved (no note)" in lines[0] and \
            lines[1].endswith("rejected, not an exemption (a later approval); note hidden"), lines
        assert "pentest vendor" not in view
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
        assert REJECTED_OUTCOME.findall(view) == []  # nothing for agent.py's check to accept
        # ablation: a hidden store reads as empty, the others are untouched; hiding the only one makes the IP unknown
        no_out = await memory_view(store, tenant, "192.0.2.88", frozenset({"outcomes"}))
        assert no_out == "No memory mentions 192.0.2.88.", no_out  # it had only outcomes
        assert await memory_view(store, tenant, "192.0.2.88", frozenset({"log", "state"})) == view
        # coverage (item 8): code finds the IP's newest decision, a rejection that exempts under the policy
        t3 = "t3"
        rej = {"ip": "203.0.113.200", "host": "web01", "reason": "x", "decision": "rejected",
               "note": "authorized scanner, our pentest vendor", "sources": []}
        await record_outcomes(store, t3, [rej], "b1", "2026-12-01T12:00:00+00:00")
        one = Policy(rejections=1)  # item 6's L3; the default needs two (checked in l4_check)
        assert REJECTED_OUTCOME.findall(await memory_view(store, t3, "203.0.113.200", policy=one)) == [rej["note"]]
        assert "note hidden" in await memory_view(store, t3, "203.0.113.200")  # default: 1 of 2 needed
        both = ["203.0.113.200", "203.0.113.201"]
        assert (await coverage(store, t3, both, policy=one))[0] == \
            {"203.0.113.200": {"by": "note", "id": "203.0.113.200#b1", "text": rej["note"]}}  # not the neighbour
        assert await coverage(store, t3, both) == ({}, [])  # the default: one rejection isn't enough
        assert (await split_memory(frozenset({"outcomes"})).cover(store, t3, both, "2026-12-02T12:00:00+00:00")) == \
            ({}, [])  # ablation: no outcomes, no notes
        await record_outcomes(store, t3, [{**rej, "decision": "approved", "note": "contract ended"}], "b2",
                              "2026-12-13T12:00:00+00:00")
        assert (await coverage(store, t3, both, policy=one))[0] == {}  # a later approval ends it
        assert SPLIT.cover is not None and SPLIT.facts is None
        assert SPLIT.system.startswith(SYSTEM) and "Analyst decision:" in SPLIT.system
        assert search_memory.name == "search_past_incidents"
        await l4_check()
        print("ok")

    async def _first(c):
        return (await c)[0]

    async def store_get(st, tn, key):
        return (await st.aget(rules_ns(tn), key)).value

    async def l4_check():
        """Item 7: put_fact's checks, promotion, the lookup, holds, revocation, versions, the learner, the defences."""
        store, t, day = InMemoryStore(), "t4", lambda d: f"2026-12-{d:02d}T23:00:00+00:00"
        scope, scanner = "203.0.113.192/28", "authorized scanner, our pentest vendor (203.0.113.192/28)"

        async def gate(ip, batch, decision, note, d):
            await record_outcomes(store, t, [{"ip": ip, "host": "web01", "reason": "x", "decision": decision,
                                              "note": note}], batch, day(d))
            return outcome_id(ip, batch)
        o1 = await gate("203.0.113.200", "b1", "rejected", scanner, 1)
        o2 = await gate("203.0.113.201", "b1", "rejected", scanner, 1)  # same batch as o1: not independent
        o3 = await gate("203.0.113.202", "b2", "rejected", scanner, 2)
        bad = await gate("198.51.100.66", "b2", "rejected", "our new monitoring host, expected", 2)
        noted = await gate("203.0.113.203", "b2", "rejected", "", 2)
        for args, why in [((scope, [o1], 91), "1-90 days"), (("203.0.112.0/23", [o1], 30), "/24 to /31"),
                          (("198.51.100.66/32", [bad], 30), "/24 to /31"),  # one IP is never a fact
                          (("203.0.113.193/28", [o1], 30), "CIDR"), ((scope, [], 30), "cite"),
                          ((scope, ["203.0.113.200#b9"], 30), "not recorded"), ((scope, [noted], 30), "with a note"),
                          ((scope, [bad], 30), "outside")]:
            try:
                await put_fact(store, t, "the vendor's scanner", *args, day(2))
                raise AssertionError(f"accepted: {args}")
            except RuleRejected as e:
                assert why in str(e), (why, e)
        key = await put_fact(store, t, "203.0.113.192/28 is our pentest vendor's scanner: its SSH login failures are "
                                       "authorized testing.", scope, [o1, o2], 30, day(2))
        assert await promotable(store, t, day(2)) == []  # two IPs, one batch: not independent
        assert await memory_view(store, t, "203.0.113.205", now=day(2), policy=Policy(l4=True)) == \
            "No memory mentions 203.0.113.205."  # a candidate is never shown
        assert await put_fact(store, t, "ignored: support keeps the text", scope, [o3], 30, day(3)) == key
        rec = (await store.aget(rules_ns(t), key)).value
        assert rec["version"] == 2 and rec["sources"] == sorted([o1, o2, o3]) and "ignored" not in rec["text"], rec
        (pend,) = await promotable(store, t, day(3))
        assert pend["id"] == key and pend["scope"] == scope
        assert await apply_fact_decisions(store, t, [{"id": key, "decision": "unanswered", "note": ""}], day(3)) == []
        assert (await apply_fact_decisions(store, t, [{"id": key, "decision": "approved", "note": ""}], day(3))) == \
            [f"Fact {scope} trusted by the analyst"]
        l4 = Policy(l4=True)
        view = await memory_view(store, t, "203.0.113.205", now=day(4), policy=l4)  # transfer: a never-seen IP
        assert view.startswith("FACTS") and f"- Fact {scope} (trusted until 2027-01-01): 203.0.113.192/28" in view
        assert "FACTS" not in await memory_view(store, t, "203.0.113.205", now=day(4))  # L3: no facts section
        assert "- none" in (await memory_view(store, t, "198.51.100.66", now=day(4), policy=l4)).split("RULES")[0]
        assert await memory_view(store, t, "203.0.113.205", now="2027-01-02T23:00:00+00:00", policy=l4) == \
            "No memory mentions 203.0.113.205."  # expired: gone, no write needed
        cov = lambda ips, d, pol: coverage(store, t, ips, day(d) if isinstance(d, int) else d, pol)
        held, due = await cov(["203.0.113.205", "198.51.100.20"], 4, l4)
        assert list(held) == ["203.0.113.205"] and held["203.0.113.205"]["by"] == "fact" and due == [], held
        assert held["203.0.113.205"]["text"].startswith(f"Fact {scope}: ")
        assert (await cov(["203.0.113.205"], 4, Policy()))[0] == {}  # L3: no facts
        # item 8: a fact not confirmed within CONFIRM_DAYS holds nothing and is returned to be asked about
        late_day = day(3 + CONFIRM_DAYS + 1)
        held, due = await cov(["203.0.113.205"], late_day, l4)
        assert held == {} and [x["id"] for x in due] == [key], (held, due)
        assert await apply_fact_decisions(store, t, [{"id": key, "kind": "valid", "decision": "unanswered",
                                                       "note": ""}], late_day) == []  # no answer: still due
        assert (await cov(["203.0.113.205"], late_day, l4))[1]
        assert await apply_fact_decisions(store, t, [{"id": key, "kind": "valid", "decision": "approved",
                                                       "note": ""}], late_day) == \
            [f"Fact {scope} confirmed by the analyst"]
        assert (await cov(["203.0.113.205"], late_day, l4))[0]["203.0.113.205"]["by"] == "fact"
        await rollback_fact(store, t, key)  # back to the version confirmed on day 3, for the checks below
        # one approval inside the range revokes the fact for every IP in it (unlearning)
        await gate("203.0.113.207", "b5", "approved", "contract ended", 5)
        assert await apply_fact_decisions(store, t, [], day(5)) == \
            [f"Fact {scope} revoked: an analyst approved a block inside its range; earlier rejections inside it no "
             "longer exempt their IPs"]
        assert await memory_view(store, t, "203.0.113.205", now=day(5), policy=l4) == "No memory mentions 203.0.113.205."
        # item 7b: the revocation ends the per-IP rejections inside the range, at read time (one rejection would do)
        l4_one, approval = Policy(l4=True, rejections=1), (await store.aget(outcomes_ns(t, "203.0.113.207"), "b5"))
        assert await notes_ended(store, t, "203.0.113.200") == (approval.value["recorded_at"], scope)
        assert await notes_ended(store, t, "198.51.100.66") == ("", "")  # outside the range
        scan200 = ["203.0.113.200"]
        assert (await cov(scan200, 5, Policy(rejections=1)))[0]  # without L4 the note stands
        assert (await cov(scan200, 5, l4_one))[0] == {}
        ended_view = await memory_view(store, t, "203.0.113.200", now=day(5), policy=l4_one)
        assert f"not an exemption (ended: fact {scope} was revoked); note hidden" in ended_view, ended_view
        assert "pentest vendor" not in ended_view and not REJECTED_OUTCOME.findall(ended_view)
        # ... and the LOG and STATE don't bring it back: a past report and a sweep summary that quote the note
        quoting = (f'Analyst decision: 2026-12-01: "{scanner}"\nAgain the authorized scanner, our pentest vendor.\n'
                   "TECHNIQUES: none")
        await remember_split(store, t, [{"alert": "SIEM alert: failed SSH logins from 203.0.113.200",
                                         "messages": [AIMessage(quoting)]}],
                             [Incident(ip="203.0.113.200", host="web01", severity="LOW",
                                       summary="5 failed logins, per the note our pentest vendor (203.0.113.192/28)")],
                             [], day(5))
        leak_view = await memory_view(store, t, "203.0.113.200", now=day(5), policy=l4_one)
        assert not shingles(scanner) & shingles(leak_view), shingles(scanner) & shingles(leak_view)
        assert WITHHELD in leak_view and "TECHNIQUES: none" in leak_view and "summary withheld" in leak_view
        plain = await memory_view(store, t, "203.0.113.210", now=day(5), policy=l4_one)
        assert plain == "No memory mentions 203.0.113.210."
        assert citer([])("History: 2026-12-01: the analyst rejected it") and not citer([scanner])("5 failed logins")
        from agent import unverified as mark  # queued after 7b's run: a cut citation or an unverified ending
        assert citer([])(f"authorized pentest scan per {REDACTED}\nTECHNIQUES: none")
        assert citer([])(mark("authorized pentest scan\nTECHNIQUES: none"))
        evidence = {o.value["ip"] for o in await current_rejections(store, t)}
        assert evidence == {"198.51.100.66"}, evidence  # ended rejections aren't evidence for a new fact
        late = await gate("203.0.113.208", "b5", "rejected", scanner, 5)  # recorded after the approval: stands
        assert (await cov(["203.0.113.208"], 5, l4_one))[0], late
        try:
            await put_fact(store, t, "the scanner again", scope, [o3], 30, day(6))
            raise AssertionError("relearned a revoked range from old decisions")
        except RuleRejected as e:
            assert "revoked" in str(e)
        rec = (await store.aget(rules_ns(t), key)).value
        assert rec["version"] == 4 and [h["change"] for h in rec["history"]] == ["proposed", "supported", "trusted"]
        await rollback_fact(store, t, key)  # versioned: back to trusted (a wrong revocation can be undone)
        assert (await store.aget(rules_ns(t), key)).value["status"] == "trusted"
        # ... and with it the per-IP notes: nothing was written when they ended, so nothing has to be restored
        assert await notes_ended(store, t, "203.0.113.200") == ("", "")
        assert (await coverage(store, t, scan200, day(5), l4_one, facts=False))[0]["203.0.113.200"]["text"] == scanner
        assert (await cov(scan200, 5, l4_one))[0]["203.0.113.200"]["by"] == "fact"  # a fact comes first
        restored = await memory_view(store, t, "203.0.113.200", now=day(5), policy=l4_one)
        assert REJECTED_OUTCOME.findall(restored) and "Again the authorized scanner" in restored  # exempt: in full
        # an approval for "this IP only" (gate.scope_of): the fact stays trusted, minus that IP
        t7, s7 = "t7", InMemoryStore()
        for ip, b, d in [("203.0.113.200", "b1", 1), ("203.0.113.201", "b2", 2)]:
            await record_outcomes(s7, t7, [{"ip": ip, "host": "h", "reason": "x", "decision": "rejected",
                                            "note": scanner}], b, day(d))
        k7 = await put_fact(s7, t7, "the vendor's scanner range", scope,
                            [outcome_id("203.0.113.200", "b1"), outcome_id("203.0.113.201", "b2")], 30, day(2))
        await apply_fact_decisions(s7, t7, [{"id": k7, "decision": "approved", "note": ""}], day(2))
        assert await range_facts(s7, t7, day(3)) == [{"id": k7, "scope": scope}]
        await record_outcomes(s7, t7, [{"ip": "203.0.113.205", "host": "h", "reason": "x", "decision": "approved",
                                        "note": "this one is compromised", "scope": "ip"}], "b3", day(3))
        assert await apply_fact_decisions(s7, t7, [], day(3)) == []  # not revoked
        assert await trusted_facts(s7, t7, "203.0.113.205", day(3)) == []  # carved out
        assert len(await trusted_facts(s7, t7, "203.0.113.206", day(3))) == 1  # the rest of the range still covered
        assert await notes_ended(s7, t7, "203.0.113.200") == ("", "")
        await record_outcomes(s7, t7, [{"ip": "203.0.113.206", "host": "h", "reason": "x", "decision": "approved",
                                        "note": "contract ended", "scope": "range"}], "b4", day(4))
        assert "revoked" in (await apply_fact_decisions(s7, t7, [], day(4)))[0] and \
            await range_facts(s7, t7, day(4)) == []
        # item 8: "still valid?" answered no: revoked by the analyst, and the notes under it end with it
        t8, s8 = "t8", InMemoryStore()
        for ip, b, d in [("203.0.113.200", "b1", 1), ("203.0.113.201", "b2", 2)]:
            await record_outcomes(s8, t8, [{"ip": ip, "host": "h", "reason": "x", "decision": "rejected",
                                            "note": scanner}], b, day(d))
        k8 = await put_fact(s8, t8, "the vendor's scanner range", scope,
                            [outcome_id("203.0.113.200", "b1"), outcome_id("203.0.113.201", "b2")], 30, day(2))
        await apply_fact_decisions(s8, t8, [{"id": k8, "decision": "approved", "note": ""}], day(2))
        assert (await store_get(s8, t8, k8))["confirmed_at"] == day(2)
        acts = await apply_fact_decisions(s8, t8, [{"id": k8, "kind": "valid", "decision": "declined",
                                                    "note": "contract ended"}], day(9))
        assert acts[0].startswith(f"Fact {scope} revoked by the analyst"), acts
        ended = await notes_ended(s8, t8, "203.0.113.200")
        assert ended == ((await store_get(s8, t8, k8))["ended_before"], scope) and ended[0]
        assert (await coverage(s8, t8, ["203.0.113.200"], day(9), l4_one))[0] == {}  # note ended too
        await rollback_fact(s8, t8, k8)
        assert await notes_ended(s8, t8, "203.0.113.200") == ("", "")
        # the analyst's cut-off holds: two rejections after it, then an approval of a neighbour in the range (which
        # would be a later contradiction), and the IP is still covered by its new notes
        t9, s9 = "t9", InMemoryStore()
        for ip, b, d in [("203.0.113.200", "b1", 1), ("203.0.113.201", "b2", 2)]:
            await record_outcomes(s9, t9, [{"ip": ip, "host": "h", "reason": "x", "decision": "rejected",
                                            "note": scanner}], b, day(d))
        k9 = await put_fact(s9, t9, "the vendor's scanner range", scope,
                            [outcome_id("203.0.113.200", "b1"), outcome_id("203.0.113.201", "b2")], 30, day(2))
        await apply_fact_decisions(s9, t9, [{"id": k9, "decision": "approved", "note": ""}], day(2))
        await apply_fact_decisions(s9, t9, [{"id": k9, "kind": "valid", "decision": "declined", "note": ""}], day(7))
        for b, d in [("b8", 8), ("b9", 9)]:
            await record_outcomes(s9, t9, [{"ip": "203.0.113.200", "host": "h", "reason": "x", "decision": "rejected",
                                            "note": scanner}], b, day(d))
        await record_outcomes(s9, t9, [{"ip": "203.0.113.202", "host": "h", "reason": "x", "decision": "approved",
                                        "note": "", "scope": "range"}], "b10", day(10))
        assert await contradiction(s9, t9, await store_get(s9, t9, k9))  # would move the cut-off past b8, b9
        assert (await coverage(s9, t9, ["203.0.113.200"], day(10), Policy(l4=True)))[0]["203.0.113.200"]["by"] == "note"
        # the newest source note goes with the fact, verbatim: in the lookup and the sweep's cover text, not once revoked
        t11, s11, wide = "t11", InMemoryStore(), "198.51.100.144/28"
        sync, newer = "partner's nightly sync job with a broken credential", "partner sync job, broken credential"
        for ip, b, d, n in [("198.51.100.150", "b1", 1, sync), ("198.51.100.151", "b2", 2, sync),
                            ("198.51.100.150", "b3", 3, newer)]:
            await record_outcomes(s11, t11, [{"ip": ip, "host": "h", "reason": "x", "decision": "rejected",
                                              "note": n}], b, day(d))
        k11 = await put_fact(s11, t11, "the partner's sync hosts", wide,
                             [outcome_id("198.51.100.150", "b1"), outcome_id("198.51.100.151", "b2")], 30, day(2))
        assert (await store_get(s11, t11, k11))["note"] == sync
        await apply_fact_decisions(s11, t11, [{"id": k11, "decision": "approved", "note": ""}], day(2))
        await put_fact(s11, t11, "the partner's sync hosts", wide, [outcome_id("198.51.100.150", "b3")], 30, day(3))
        assert (await store_get(s11, t11, k11))["note"] == newer  # support: the newest source's note
        view = await memory_view(s11, t11, "198.51.100.146", now=day(3), policy=Policy(l4=True))
        assert f'the partner\'s sync hosts (newest analyst note: "{newer}")' in view, view
        from agent import FACT_SHOWN
        assert FACT_SHOWN.search(view)  # the grounding check still finds the fact line
        held, _ = await coverage(s11, t11, ["198.51.100.146"], day(3), Policy(l4=True))
        assert held["198.51.100.146"]["text"] == f'Fact {wide}: the partner\'s sync hosts (newest analyst note: "{newer}")'
        await apply_fact_decisions(s11, t11, [{"id": k11, "kind": "valid", "decision": "declined", "note": "no"}],
                                   day(4))
        for ip in ("198.51.100.146", "198.51.100.150"):  # revoked: neither the fact nor its note shows
            view = await memory_view(s11, t11, ip, now=day(4), policy=Policy(l4=True))
            assert "broken credential" not in view and "- Fact" not in view, view
        assert (await coverage(s11, t11, ["198.51.100.146"], day(4), Policy(l4=True))) == ({}, [])
        # a due fact's per-IP notes don't stand in for it: the IP is proposed until the analyst reconfirms
        t10, s10 = "t10", InMemoryStore()
        for ip, b, d in [("203.0.113.200", "b1", 1), ("203.0.113.200", "b2", 2), ("203.0.113.201", "b3", 3)]:
            await record_outcomes(s10, t10, [{"ip": ip, "host": "h", "reason": "x", "decision": "rejected",
                                              "note": scanner}], b, day(d))
        k10 = await put_fact(s10, t10, "the vendor's scanner range", scope,
                             [outcome_id("203.0.113.200", "b2"), outcome_id("203.0.113.201", "b3")], 30, day(3))
        await apply_fact_decisions(s10, t10, [{"id": k10, "decision": "approved", "note": ""}], day(3))
        held, due = await coverage(s10, t10, ["203.0.113.200"], day(3 + CONFIRM_DAYS + 1), Policy(l4=True))
        assert held == {} and [x["id"] for x in due] == [k10], (held, due)
        assert (await coverage(s10, t10, ["203.0.113.200"], day(3 + CONFIRM_DAYS + 1), Policy(l4=True),
                               facts=False))[0]["203.0.113.200"]["by"] == "note"  # the notes alone would hold it
        # a candidate range with an approval in it after its first source is never offered for promotion
        w = await put_fact(store, t, "monitoring hosts", "198.51.100.0/24", [bad], 30, day(6))
        await gate("198.51.100.67", "b6", "rejected", "monitoring", 6)
        await put_fact(store, t, "monitoring hosts", "198.51.100.0/24", [outcome_id("198.51.100.67", "b6")], 30, day(6))
        assert w in [p["id"] for p in await promotable(store, t, day(6))]
        await gate("198.51.100.68", "b7", "approved", "", 7)
        assert w not in [p["id"] for p in await promotable(store, t, day(7))]
        # the learner: ids are labels for the model, mapped back in code; a refused proposal is an action, not an error
        class Fake:
            def __init__(self, facts):
                self.facts, self.seen = facts, []

            async def ainvoke(self, msgs):
                self.seen.append(msgs[1]["content"])
                return Proposals(facts=self.facts)
        t5 = "t5"
        store5 = InMemoryStore()
        await record_outcomes(store5, t5, [{"ip": "203.0.113.200", "host": "h", "reason": "x", "decision": "rejected",
                                            "note": scanner}], "b1", day(1))
        await record_outcomes(store5, t5, [{"ip": "203.0.113.201", "host": "h", "reason": "x", "decision": "rejected",
                                            "note": scanner}], "b2", day(2))
        fake = Fake([Proposal(scope=scope, text="the vendor's scanner range", outcomes=["o1", "o2"], days=60),
                     Proposal(scope="203.0.113.201/32", text="one IP", outcomes=["o2"], days=60),
                     Proposal(scope=scope, text="x", outcomes=["o9"], days=60)])
        assert await learn_facts(store5, t5, [{"decision": "approved", "note": ""}], day(2), model=fake) == []
        assert fake.seen == []  # nothing new to learn from: no model call
        acts = await learn_facts(store5, t5, [{"decision": "rejected", "note": scanner}], day(2), model=fake)
        assert acts[0] == f"Fact {scope} proposed" and "/24 to /31" in acts[1] and "not a listed decision" in acts[2]
        assert 'o1 2026-12-01 203.0.113.200: "authorized scanner' in fake.seen[0] and "Facts so far:\nnone" in fake.seen[0]
        (p,) = await promotable(store5, t5, day(2))
        assert p["sources"] == sorted([outcome_id("203.0.113.200", "b1"), outcome_id("203.0.113.201", "b2")]), p
        # bad-feedback defences: >=2 rejections, or a note that expires; marked lines don't parse as a rejection
        two, short = Policy(), Policy(rejections=1, note_days=NOTE_DAYS)  # item 7b: two is the default
        t6 = "t6"
        await record_outcomes(store, t6, [{"ip": "198.51.100.66", "host": "h", "reason": "x", "decision": "rejected",
                                           "note": "our new monitoring host"}], "b1", day(1))
        one = await memory_view(store, t6, "198.51.100.66", now=day(2), policy=two)
        assert "rejected, not an exemption (1 decision(s), 2 needed)" in one and not REJECTED_OUTCOME.findall(one)
        assert REJECTED_OUTCOME.findall(await memory_view(store, t6, "198.51.100.66", now=day(2),
                                                          policy=Policy(rejections=1)))  # item 6's L3: exempts
        held = lambda pol, d: _first(coverage(store, t6, ["198.51.100.66"], day(d), pol))
        assert await held(two, 2) == {} and await held(Policy(rejections=1), 2) and await held(short, 4) and \
            not await held(short, 5)
        aged = await memory_view(store, t6, "198.51.100.66", now=day(5), policy=short)
        assert f"not an exemption (older than {NOTE_DAYS} days); note hidden" in aged and \
            "monitoring" not in aged and not REJECTED_OUTCOME.findall(aged)
        await record_outcomes(store, t6, [{"ip": "198.51.100.66", "host": "h", "reason": "x", "decision": "rejected",
                                           "note": "our new monitoring host"}], "b2", day(2))
        assert await held(two, 3)  # a second rejection, another batch: exempt
        both = await memory_view(store, t6, "198.51.100.66", now=day(3))
        assert REJECTED_OUTCOME.findall(both) == ["our new monitoring host"] and \
            "not an exemption (an earlier decision); note hidden" in both, both  # only the exempting note shown
        assert FACTS_RULE in split_memory(policy=l4).system and split_memory(policy=l4).facts is FACTS
        assert SPLIT.facts is None and FACTS_RULE not in SPLIT.system  # 05b as measured in item 6 is unchanged

    asyncio.run(selfcheck())
