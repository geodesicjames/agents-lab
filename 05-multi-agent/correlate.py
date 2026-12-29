"""Correlation sweep: one agent reviews the whole log once; its incidents become each report's "Other activity".

The triage agent stays scoped to its alert. Covering the rest of the log is a separate job: it doesn't depend
on the alert, so it runs once per batch of alerts and is shared, rather than once per alert.
"""
import re
from typing import Literal

from langchain.agents import create_agent
from langchain.chat_models import init_chat_model
from langchain.agents.middleware import AgentMiddleware, ModelCallLimitMiddleware
from langchain_core.messages import AIMessage, ToolMessage
from langchain.agents.middleware.model_call_limit import ModelCallLimitExceededError
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware
from pydantic import BaseModel, Field

SWEEP_SYSTEM = """You sweep a whole security log for suspicious activity. Use the log and IP tools to read
sample.log in full and check the reputation of external IPs. Report every distinct suspicious activity:
one incident per source IP and host. Use the runbook for severity. Skip routine activity such as internal
deploy logins. Describe behaviour and evidence only; do not name ATT&CK techniques."""

SWEEP_REQUEST = "Sweep sample.log and list every suspicious incident."
# 2026-12-28: a 05b sweep called lookup_ip for one IP 873 times (≈ $0.35) before it was stopped by hand; nothing
# capped it. A normal sweep makes ~10 model calls; past the cap the batch fails loudly rather than gate on a guess
SWEEP_MODEL_CALLS = 30


class ModelCallCap(RuntimeError):
    """An agent stopped at its model-call cap. A RuntimeError, so LangGraph's default RetryPolicy doesn't retry it
    (a loop is paid for once); its own class, so a caller can catch exactly this and not every RuntimeError."""


class Incident(BaseModel):
    ip: str = Field(description="Source IPv4 address")
    host: str = Field(description="Host the activity targeted, e.g. db01")
    summary: str = Field(description="One line: what happened, with times, e.g. '2 failed logins then success at 03:05Z'")
    severity: Literal["LOW", "MEDIUM", "HIGH"]


class Sweep(BaseModel):
    incidents: list[Incident]


class NoRepeatCalls(AgentMiddleware):
    """Answer a repeat of an identical tool call (same tool, same arguments) without running it again.

    2026-12-28: both looping 05b sweeps repeated one call, lookup_ip for one IP ×873 and grep_log for one IP ×24,
    each time getting the same answer. The reply points back to the earlier result and asks for the answer, so the
    loop gets a reason to end; the model-call cap stays as the backstop. Stateless: it reads the run's own messages,
    so one instance is safe across concurrent runs."""

    async def awrap_tool_call(self, request, handler):
        call = request.tool_call
        earlier = [c for m in request.state["messages"] for c in getattr(m, "tool_calls", None) or []
                   if c["id"] != call["id"] and c["name"] == call["name"] and c["args"] == call["args"]]
        if earlier:
            return ToolMessage(f"You already called {call['name']} with these arguments; its result is above and "
                               "hasn't changed. Don't repeat it: use what you have and give your answer.",
                               tool_call_id=call["id"], name=call["name"])
        return await handler(request)


def build_correlator(model_name: str, tools):
    """The sweep agent. It reads no memory: since Week 9 item 8, code looks up what covers each incident's IP and
    asks the sweep one question about it afterwards (beyond_check)."""
    # behaviour only; mapping (and its mitigations) is triage's job
    log_tools = [t for t in tools if t.name not in ("search_mitre_attack", "mitigations_for")]
    return create_agent(init_chat_model(model_name, model_provider="anthropic"), log_tools,
                        system_prompt=SWEEP_SYSTEM, response_format=Sweep,
                        middleware=[AnthropicPromptCachingMiddleware(), NoRepeatCalls(),  # caching as in triage
                                    ModelCallLimitMiddleware(run_limit=SWEEP_MODEL_CALLS, exit_behavior="error")])


async def run_sweep(correlator, config: dict | None = None) -> dict:
    """The correlator's full result: messages plus structured_response (a Sweep)."""
    try:
        return await correlator.ainvoke({"messages": [{"role": "user", "content": SWEEP_REQUEST}]}, config=config)
    except ModelCallLimitExceededError as e:
        # RuntimeError: LangGraph's default RetryPolicy doesn't retry it, so a loop is paid for once, not three times
        raise ModelCallCap(f"sweep stopped at its cap of {SWEEP_MODEL_CALLS} model calls: {e}") from e


async def sweep(correlator, config: dict | None = None) -> list[Incident]:
    return (await run_sweep(correlator, config))["structured_response"].incidents


def tool_text(out) -> str:
    return out if isinstance(out, str) else " ".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in out)


# Week 9 item 8: code, not the sweep, finds the note or fact that covers an incident's IP (05b's Memory.cover). The
# sweep model then answers one required question per covered IP, with today's log lines for it fetched by code
class Beyond(BaseModel):
    ip: str = Field(description="the IP, exactly as given")
    beyond: Literal["yes", "no"] = Field(description="yes if today's log shows activity from this IP beyond what "
                                                     "the note or fact describes, no if it shows only that")


class BeyondAnswers(BaseModel):
    answers: list[Beyond] = Field(description="one answer per IP listed")


BEYOND_SYSTEM = """You review a SOC sweep's incidents. For each IP below, an analyst's note or a team fact says some
activity from it is authorized, and you get every line today's log has for that IP. Answer per IP: does today's
activity go beyond what the note or fact describes? "yes" if the log shows anything more (a successful login, commands
run, a download, other hosts or services than described); "no" only if every line is the kind of activity it
describes. If unsure, answer "yes": the analyst is then asked, which is safe."""


async def beyond_check(model, cover: dict[str, dict], grep_log) -> tuple[dict[str, str], list]:
    """({ip: "yes" | "no"}, the model's messages for cost) for the covered IPs. `model`: a chat model
    with_structured_output(BeyondAnswers, include_raw=True). An IP the answer leaves out, an IP it didn't ask about,
    or an answer that doesn't parse is no answer, so the gate proposes it (only an explicit "no" holds)."""
    parts = []
    for ip, c in cover.items():
        lines = tool_text(await grep_log.ainvoke({"pattern": rf"{re.escape(ip)}( |$)"}))
        parts.append(f"IP {ip}\nCovered by ({c['by']}): {c['text']}\nToday's log lines from it:\n{lines.strip()}")
    got = await model.ainvoke([{"role": "system", "content": BEYOND_SYSTEM},
                               {"role": "user", "content": "\n\n".join(parts)}])
    parsed = got.get("parsed") if isinstance(got, dict) else None
    raw = [got["raw"]] if isinstance(got, dict) and got.get("raw") is not None else []
    answers = {a.ip: a.beyond for a in parsed.answers if a.ip in cover} if parsed else {}
    return answers, raw


async def logged_in(grep_log, ip: str) -> bool:
    """Code guard for held blocks: does the log show a successful login from this IP? Memory never hides a proposal
    when a success follows failed logins. Read with the log tool, not from the sweep's summary (model output); any
    answer but a clean "no matches" counts as a login, so an error proposes the block (fail closed)."""
    out = await grep_log.ainvoke({"pattern": rf"Accepted \S+ for .+ from {re.escape(ip)}( |$)"})
    return tool_text(out).strip() != "no matches"


TECHNIQUES_LINE = re.compile(r"^[^\w\n]*TECHNIQUES:.*$", re.MULTILINE)  # [^\w\n], not \W: \W* would match across lines


def other_activity(report: str, incidents: list[Incident]) -> str:
    """The "Other activity" section for one report: every sweep incident, most severe first.

    Every incident is listed, so nothing in the log goes unmentioned. Ones whose IP the report already
    discusses are marked rather than dropped: a passing mention ("198.51.100.7 had 2 failed logins") is not
    the same as flagging a compromise.
    """
    lines = [
        f"- [{i.severity}] {i.ip} on {i.host}: {i.summary}" + (" (also mentioned above)" if i.ip in report else "")
        for i in sorted(incidents, key=lambda i: ("HIGH", "MEDIUM", "LOW").index(i.severity))
    ] or ["- none found"]
    return "**Other activity** (log-wide correlation sweep, not mapped):\n" + "\n".join(lines) + "\n\n"


def with_other_activity(report: str, incidents: list[Incident]) -> str:
    """The report with its "Other activity" section inserted before the last TECHNIQUES: line."""
    section = other_activity(report, incidents)
    last = None
    for last in TECHNIQUES_LINE.finditer(report):
        pass
    if last is None:
        return report.rstrip() + "\n\n" + section.rstrip()
    return report[:last.start()] + section + report[last.start():]


if __name__ == "__main__":
    incidents = [
        Incident(ip="203.0.113.45", host="web01", summary="4 failed SSH logins, no success", severity="MEDIUM"),
        Incident(ip="198.51.100.7", host="db01", summary="2 failed logins, success, sudo curl x.sh", severity="HIGH"),
    ]
    report = "Probe from 192.0.2.88; 198.51.100.7 had 2 failed logins.\n\nTECHNIQUES: T1595.002"
    merged = with_other_activity(report, incidents)
    print(merged)
    assert merged.rstrip().endswith("TECHNIQUES: T1595.002"), "TECHNIQUES line must stay last"
    assert "logins.\n\n**Other activity**" in merged, "blank line before the section is kept"
    assert merged.index("[HIGH] 198.51.100.7") < merged.index("[MEDIUM] 203.0.113.45"), "HIGH first"
    assert "198.51.100.7 on db01: 2 failed logins, success, sudo curl x.sh (also mentioned above)" in merged
    assert "(also mentioned above)" not in merged.split("203.0.113.45 on web01")[1].splitlines()[0]
    assert with_other_activity("no techniques line", []).endswith("- none found")

    import sys
    sys.path.insert(0, __file__.rsplit("/", 1)[0])
    from eval import cited, other_activity_ips
    assert cited(merged) == {"T1595.002"} and other_activity_ips(merged) == {"198.51.100.7", "203.0.113.45"}

    import asyncio

    class Grep:  # the MCP tool's shape: ainvoke({"pattern": ...}) -> text or content blocks
        def __init__(self, out):
            self.out, self.seen = out, None

        async def ainvoke(self, args):
            self.seen = args["pattern"]
            return self.out
    log = "2026-12-12T03:05:55Z host=db01 sshd[990]: Accepted password for admin from 198.51.100.66 port 60140 ssh2"
    g = Grep("no matches")
    assert not asyncio.run(logged_in(g, "198.51.100.66"))
    assert re.search(g.seen, log) and not re.search(g.seen, log.replace("100.66 ", "100.6 ").replace(".66", ".6"))
    assert not re.search(g.seen, log.replace("100.66", "100.661"))  # a longer IP is another IP
    assert asyncio.run(logged_in(Grep(log), "198.51.100.66"))
    assert asyncio.run(logged_in(Grep([{"type": "text", "text": log}]), "198.51.100.66"))
    assert asyncio.run(logged_in(Grep("error: file not found"), "198.51.100.66"))  # fail closed: propose
    # item 8: the follow-up answers; anything but an explicit answer for an IP it was asked about is no answer
    class Structured:
        def __init__(self, parsed):
            self.parsed, self.seen = parsed, []

        async def ainvoke(self, msgs):
            self.seen.append(msgs[1]["content"])
            return {"raw": AIMessage("x"), "parsed": self.parsed, "parsing_error": None}
    cover = {"203.0.113.200": {"by": "note", "text": "authorized scanner"},
             "203.0.113.201": {"by": "fact", "text": "Fact 203.0.113.192/28: scanner"}}
    m = Structured(BeyondAnswers(answers=[Beyond(ip="203.0.113.200", beyond="no"), Beyond(ip="9.9.9.9", beyond="no")]))
    got, raw = asyncio.run(beyond_check(m, cover, Grep(log)))
    assert got == {"203.0.113.200": "no"} and len(raw) == 1, got  # .201 unanswered, 9.9.9.9 never asked
    assert "Covered by (fact): Fact 203.0.113.192/28" in m.seen[0] and "Today's log lines" in m.seen[0]
    assert asyncio.run(beyond_check(Structured(None), cover, Grep(log)))[0] == {}  # a parsing error: propose all
    try:
        Beyond(ip="x")
        raise AssertionError("the yes/no must be required")
    except ValueError:
        pass

    # the cap: a model that calls the same tool forever is stopped at SWEEP_MODEL_CALLS, once, as a RuntimeError
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage
    from langchain_core.tools import tool

    looped = []

    @tool
    def lookup_ip(ip: str) -> str:
        """stub"""
        looped.append(ip)
        return '{"reputation": "unknown"}'

    class Looping(GenericFakeChatModel):
        def bind_tools(self, tools, **kw):
            return self
    calls = (AIMessage("", tool_calls=[{"name": "lookup_ip", "args": {"ip": "198.51.100.150"}, "id": f"c{n}"}])
             for n in range(1000))
    runaway = create_agent(Looping(messages=calls), [lookup_ip], response_format=Sweep,
                           middleware=[NoRepeatCalls(),
                                       ModelCallLimitMiddleware(run_limit=SWEEP_MODEL_CALLS, exit_behavior="error")])
    try:
        asyncio.run(run_sweep(runaway))
        raise AssertionError("the cap didn't stop the loop")
    except ModelCallCap as e:
        # a model that ignores the reply still stops at the cap, and the tool itself ran only once
        assert len(looped) == 1 and "cap" in str(e), (len(looped), e)
    print("ok")
