"""Long-term memory for the triage pipeline: past incidents in a LangGraph store, looked up by IP.

Checkpointer vs store: a checkpointer saves one thread's state step by step (Week 4: resume, time travel). A store
holds data any thread or run can read: here, every finished triage report, so a later alert about the same IP
can see what was concluded before.

Layout: namespace (tenant, "incidents", ip with dashes) -> key incident id -> {"alert", "report", "techniques", "triaged_at"}.
A report is stored once under each of the alert's own IPs (`alert_ips`), so a lookup is a namespace read, not a scan. The tenant comes
from the run's context (`Context`), so the eval can give each batch its own empty memory.

Self-check: uv run python 05-multi-agent/memory.py
"""
import os
import re
import uuid
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

from langchain.tools import BaseTool, ToolRuntime, tool
from langgraph.store.base import BaseStore

from agents_lab.blocklist import BLOCKLIST

IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
TECHNIQUES_LINE = re.compile(r"^\W*TECHNIQUES:.*$", re.MULTILINE)
SHOWN = 3  # newest incidents per lookup
EXCERPT = 500  # characters of each past report a lookup shows


@dataclass
class Context:
    """Run-scoped settings, passed as `graph.ainvoke(..., context=Context(...))`; nested agents inherit it."""
    tenant: str = "default"  # memory namespace (this file)
    blocklist: str = str(BLOCKLIST)  # the approval gate's firewall list (gate.py); the eval uses a temp file
    now: str | None = None  # simulated time for memory records (ISO 8601), e.g. a stream's day; None: the wall clock


def clock(runtime) -> str:
    """The time memory records carry: the run's simulated time if it has one, else now (UTC, to the second)."""
    ctx = runtime.context if runtime is not None else None
    return (ctx.now if ctx is not None and ctx.now else None) or datetime.now(UTC).isoformat(timespec="seconds")


def tenant_of(runtime) -> str:
    """The run's tenant; a run started without a context (e.g. from Studio) uses the default."""
    return runtime.context.tenant if runtime.context else Context.tenant


def namespace(tenant: str, ip: str) -> tuple[str, ...]:
    # labels can't contain "." (Postgres stores the namespace as "a.b.c"), so 198.51.100.7 becomes 198-51-100-7
    return (tenant, "incidents", ip.replace(".", "-"))


def alert_ips(alert: str, messages: list) -> list[str]:
    """The alert's own IPs: those in the alert text plus those the agent looked up as the source.

    Not every IP in the report: reports name other IPs to rule them out ("203.0.113.45 is out of scope"), and filing
    the incident under those would show it in unrelated lookups. Falls back to the report's IPs if both are empty.
    """
    looked_up = {c["args"].get("ip", "") for m in messages for c in getattr(m, "tool_calls", None) or []
                 if c["name"] == "search_past_incidents"}
    ips = set(IPV4.findall(alert)) | {ip for ip in looked_up if IPV4.fullmatch(ip)}
    return sorted(ips or set(IPV4.findall(messages[-1].text)))


PROMPT_RUN = 8  # words: the run length the leak check (08-evals/checks.py) and the village study use
PROMPT_REMOVED = "[prompt text removed]"
WORD = re.compile(r"[A-Za-z0-9']+")


def scrub(report: str, prompts: list[str]) -> tuple[str, int]:
    """The report with every run of PROMPT_RUN+ words copied from a prompt replaced by a marker; how many runs were cut.

    Week 8: reports echoed the triage prompt ("the log shows no sudoers tampering or caching abuse"), and memory saved
    it, so every later reader got the instruction back as a finding. Memory holds findings; code keeps it that way.
    """
    n = PROMPT_RUN
    runs = {tuple(w[i:i + n]) for p in prompts for w in [WORD.findall(p.lower())] for i in range(len(w) - n + 1)}
    words = list(WORD.finditer(report))
    low = [m.group().lower() for m in words]
    hit = [False] * len(words)
    for i in range(len(words) - n + 1):
        if tuple(low[i:i + n]) in runs:
            hit[i:i + n] = [True] * n
    spans, i = [], 0
    while i < len(words):  # overlapping or adjacent runs become one span, one marker
        if hit[i]:
            j = i
            while j + 1 < len(words) and hit[j + 1]:
                j += 1
            spans.append((words[i].start(), words[j].end()))
            i = j
        i += 1
    for start, end in reversed(spans):
        report = report[:start] + PROMPT_REMOVED + report[end:]
    return report, len(spans)


async def remember(store: BaseStore, tenant: str, alert: str, report: str, ips: list[str],
                   prompts: list[str] = (), now: str | None = None) -> str:
    """Save one triage report under each of the given IPs, without text copied from `prompts`; returns its key."""
    report, scrubbed = scrub(report, list(prompts))
    lines = TECHNIQUES_LINE.findall(report)
    value = {"alert": alert, "report": report, "techniques": lines[-1].strip() if lines else "TECHNIQUES: ?",
             "triaged_at": now or datetime.now(UTC).isoformat(timespec="seconds"),
             "scrubbed": scrubbed}  # runs of prompt text cut: the model's leaking stays measurable
    key = uuid.uuid4().hex  # same key in every IP's namespace: one incident, several index entries
    for ip in ips:
        await store.aput(namespace(tenant, ip), key, value)
    return key


WITHHELD = "Report excerpt withheld: it cites an analyst decision, note or fact that doesn't exempt this IP now."


async def past_incidents(store: BaseStore, tenant: str, ip: str, withhold: Callable[[str], bool] | None = None) -> str:
    """`withhold` (05b, item 7b): reports it flags show only their date and TECHNIQUES line, so a note the lookup
    hides elsewhere doesn't come back through a past report that quoted it."""
    items = await store.asearch(namespace(tenant, ip), limit=100)
    if not items:
        return f"No past incidents mention {ip}."
    items.sort(key=lambda i: i.value["triaged_at"], reverse=True)

    def excerpt(i) -> str:
        if withhold and withhold(i.value["report"]):
            return f"Triaged {i.value['triaged_at']}.\n{i.value['techniques']}\n{WITHHELD}"
        return (f"Triaged {i.value['triaged_at']}. Alert: {i.value['alert']}\n{i.value['techniques']}\n"
                f"Report excerpt: {i.value['report'][:EXCERPT]}")
    shown = "\n\n".join(map(excerpt, items[:SHOWN]))
    return f"{len(items)} past incident(s) mention {ip}; newest {min(SHOWN, len(items))}:\n\n{shown}"


@tool
async def search_past_incidents(ip: str, runtime: ToolRuntime[Context]) -> str:
    """Look up earlier triaged alerts that involved an IP address, newest first.

    Call it once you know the alert's source IP, to see whether that IP was seen before and what was concluded.
    Past reports are context, not evidence: confirm everything in today's logs, and search ATT&CK yourself
    before naming a technique, even one a past report mapped.
    """
    if runtime.store is None:
        return "Incident memory is not configured for this run."
    return await past_incidents(runtime.store, tenant_of(runtime), ip)


async def remember_batch(store: BaseStore, tenant: str, triaged: list[dict], incidents: list, prompts: list[str],
                         now: str) -> dict[str, list[str]]:
    """05's writer: each triage report into the incident log; the sweep's incidents aren't kept.
    Returns this batch's log record ids per IP (the gate links outcomes to them)."""
    saved = {}
    for t in triaged:
        ips = alert_ips(t["alert"], t["messages"])
        key = await remember(store, tenant, t["alert"], t["messages"][-1].text, ips, prompts, now)
        for ip in ips:
            saved.setdefault(ip, []).append(key)
    return saved


@dataclass(frozen=True)
class Facts:
    """L4 hooks (05b, Week 9 item 7): facts about IP ranges, learned from the gate's outcomes. now: memory.clock."""
    # store, tenant, now -> candidates to ask the analyst to promote ({id, scope, text, sources}); read before interrupt
    pending: Callable[[BaseStore, str, str], Awaitable[list[dict]]]
    # store, tenant, the gate's fact decisions, now -> actions: promotions, then revocations by approvals in range
    apply: Callable[[BaseStore, str, list[dict], str], Awaitable[list[str]]]
    # store, tenant, this batch's outcomes, now, prompts -> actions: the learn node's proposals, as put_fact took them
    learn: Callable[[BaseStore, str, list[dict], str, list[str]], Awaitable[list[str]]]
    # store, tenant, now -> trusted facts ({id, scope}): the gate asks "whole range or this IP only?" on an approval
    # inside one, before the answer revokes it
    trusted: Callable[[BaseStore, str, str], Awaitable[list[dict]]] | None = None


@dataclass(frozen=True)
class Memory:
    """A pipeline's long-term memory: the lookup tool the triage agent gets, the writer the remember node calls, and
    optionally a recorder for the analyst's approve/reject decisions at the gate (None: decisions aren't kept)."""
    tool: BaseTool
    # store, tenant, triaged, incidents, prompts, now (memory.clock: the run's simulated or wall-clock time)
    # returns this batch's log record ids per IP
    remember: Callable[[BaseStore, str, list[dict], list, list[str], str], Awaitable[dict[str, list[str]]]]
    # store, tenant, outcomes, batch, now, prompts (notes are scrubbed of them)
    record: Callable[[BaseStore, str, list[dict], str, str, list[str]], Awaitable[None]] | None = None
    system: str | None = None  # the triage prompt for this memory (None: agent.SYSTEM); 05b adds its trust rule
    # the sweep's prompt addition (None: the sweep reads no memory, as in 05); with it the sweep gets `tool` too
    sweep: str | None = None
    # store, tenant, incidents, now -> {ip: note}: the incidents whose analyst_decision quotes that IP's newest
    # rejection, or a trusted fact covering it (checked in code against the store); the gate holds those blocks back
    exempt: Callable[[BaseStore, str, list, str], Awaitable[dict[str, str]]] | None = None
    facts: Facts | None = None  # L4: the gate asks to promote facts, and a learn node after it proposes them


INCIDENTS = Memory(search_past_incidents, remember_batch)  # 05: past reports only (L2); 05b adds rules, state, outcomes


@asynccontextmanager
async def postgres_store():
    """The persistent store (Postgres 18, same database as the Week 4 checkpointer)."""
    from langgraph.store.postgres.aio import AsyncPostgresStore
    async with AsyncPostgresStore.from_conn_string(os.environ["POSTGRES_URI"]) as store:
        await store.setup()  # creates/migrates the store tables; safe to run every time
        yield store


if __name__ == "__main__":
    import asyncio

    from langgraph.store.memory import InMemoryStore

    async def selfcheck():
        from langchain_core.messages import AIMessage
        store = InMemoryStore()
        report = ("198.51.100.7 logged in as postgres on db01, then fetched x.sh; 203.0.113.45 is out of scope.\n"
                  "TECHNIQUES: T1110.001, T1078")
        lookup = AIMessage("", tool_calls=[{"name": "search_past_incidents", "args": {"ip": "198.51.100.7"}, "id": "1"}])
        ips = alert_ips("SIEM alert: db01", [lookup, AIMessage(report)])
        assert ips == ["198.51.100.7"], ips  # the ruled-out 203.0.113.45 is not indexed
        assert alert_ips("C2 203.0.113.99 contacted db01", [AIMessage("not in logs")]) == ["203.0.113.99"]
        assert alert_ips("SIEM alert: db01", [AIMessage(report)]) == ["198.51.100.7", "203.0.113.45"]  # fallback
        await remember(store, "t1", "SIEM alert: db01", report, ips)
        found = await past_incidents(store, "t1", "198.51.100.7")
        assert found.startswith("1 past incident(s)") and "TECHNIQUES: T1110.001, T1078" in found, found
        assert (await past_incidents(store, "t1", "203.0.113.45")).startswith("No past")
        assert (await past_incidents(store, "t2", "198.51.100.7")).startswith("No past"), "tenants must not share"
        # the leak Week 8 found: the triage prompt's wording came back as a finding and was saved
        rule = "Mapping rule: sudo counts as T1548.003,\neven if the log shows no sudoers tampering or caching abuse."
        leaky = "T1548.003 applies even though The Log shows no sudoers tampering, or caching abuse here.\nTECHNIQUES: T1548.003"
        clean, n = scrub(leaky, [rule])
        assert n == 1 and clean == f"T1548.003 applies even though {PROMPT_REMOVED} here.\nTECHNIQUES: T1548.003", clean
        assert scrub(report, [rule]) == (report, 0)  # findings in their own words are kept
        await remember(store, "t3", "a", leaky, ["192.0.2.1"], [rule])
        (item,) = await store.asearch(namespace("t3", "192.0.2.1"))
        assert item.value["scrubbed"] == 1 and "sudoers" not in item.value["report"], item.value
        saved = await remember_batch(store, "t4", [{"alert": "SIEM alert: 198.51.100.7", "messages": [AIMessage(report)]},
                                                   {"alert": "x from 198.51.100.7", "messages": [AIMessage(report)]}],
                                     [], [], "2026-12-05T23:00:00+00:00")
        assert list(saved) == ["198.51.100.7"] and len(set(saved["198.51.100.7"])) == 2, saved  # ids per IP
        (one, _) = await store.asearch(namespace("t4", "198.51.100.7"))
        assert one.key in saved["198.51.100.7"] and one.value["triaged_at"] == "2026-12-05T23:00:00+00:00"
        print("ok")

    asyncio.run(selfcheck())
