"""Week 5 supervisor: the triage job split across a researcher and a writer, coordinated by a supervisor agent.

    supervisor ──research(task)──▶ researcher (log/IP tools, search_mitre_attack, search_past_incidents)
         │                              returns findings
         └──write_report()────────▶ writer (no tools) ──▶ final report (return_direct: ends the run)

Subagents are wrapped as tools (the LangChain 1.x "subagents" pattern; langgraph-supervisor is unmaintained).
Each runs in its own context: the supervisor sees only the researcher's findings, and the writer sees only the
findings, never the logs. Every subagent message is also copied into the supervisor's `subagent_messages`
state, so the eval can count searches, grounding and tokens across the whole team.

Swap it in for the single triage agent with TRIAGE=supervisor (pipeline.py, eval.py, regress.py all honour it).
Self-check (no model calls): uv run python 05-multi-agent/supervisor.py
"""
import operator
from typing import Annotated

from langchain.agents import AgentState, create_agent
from langchain.chat_models import init_chat_model
from langchain.messages import AIMessage, HumanMessage, ToolMessage
from langchain.tools import ToolRuntime, tool
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware
from langgraph.types import Command

from agent import (GROUNDING_NOTE, HISTORY_NOTE, MAX_REGROUNDS, MODEL, SYSTEM, TECHNIQUES_LINE, TRIAGE_MODEL_CALLS,
                   GroundingCheck, call_cap, grounding, missing_history, redact, report_body)
from memory import Context, search_past_incidents

# The researcher gets the single agent's rules unchanged, except that it reports to the writer, not to a person.
_REPORT = ("Finish with a short report: what happened, the evidence (log lines, IPs), and each ATT&CK technique ID\n"
           "with a one-line justification and its source link.")
assert _REPORT in SYSTEM, "agent.SYSTEM changed: update the researcher prompt"
RESEARCHER = SYSTEM.replace(_REPORT, (
    "Finish with your findings for a report writer who sees nothing else: what happened, the evidence (quote the\n"
    "log lines, name the IPs), each ATT&CK technique ID with a one-line justification and its source link, and the\n"
    "mitigations (below)."))

WRITER = """You write the final triage report for an on-call engineer from a researcher's findings.
You have no tools and see nothing but the findings. Structure:
1. One sentence: what happened.
2. Evidence: the log lines and IPs, quoted exactly as in the findings.
3. Techniques: each technique ID with a one-line justification and its source link, copied from the findings.
4. The History line, if the findings have one.
5. Prevent recurrence: the mitigations from the findings (ID, name, how it applies here), if they list any.
Use only technique and mitigation IDs and links that appear in the findings; never add, rename or guess one. Describe
anything else in words. Don't recommend blocking or other incident-response actions. Report only what the findings say about this alert.
End with the findings' TECHNIQUES line, unchanged (`TECHNIQUES: none` if they mapped nothing)."""

SUPERVISOR = """You coordinate the triage of one security alert. You don't investigate or write the report yourself.
1. Call research with the alert text, verbatim.
2. Read the findings. If they leave something the alert asks about unanswered (no source identified, the alert's
   indicator never checked in the logs), call research once more with one specific follow-up question.
3. Call write_report. Its output is the final report and ends the triage."""


class SupervisorState(AgentState):
    subagent_messages: Annotated[list, operator.add]  # every subagent message, for grounding and the eval


# caps per invocation (agent.call_cap); a normal supervisor run makes ~4 calls (research, maybe a follow-up, write)
SUPERVISOR_MODEL_CALLS = 15
WRITER_MODEL_CALLS = 3

def transcript(result: dict) -> list:
    """The whole team's messages, ending with the report: what pipeline.py stores and the eval scores."""
    return [*result.get("subagent_messages", []), *result["messages"]]


def build_supervisor(tools):
    model = init_chat_model(MODEL, model_provider="anthropic")
    researcher = create_agent(model, [*tools, search_past_incidents], system_prompt=RESEARCHER,
                              middleware=[AnthropicPromptCachingMiddleware(), GroundingCheck(),
                                          call_cap(TRIAGE_MODEL_CALLS)])
    # no tools: one model call per invocation (write_report's resends are separate invocations)
    writer = create_agent(model, [], system_prompt=WRITER,
                          middleware=[AnthropicPromptCachingMiddleware(), call_cap(WRITER_MODEL_CALLS)])

    @tool
    async def research(task: str, runtime: ToolRuntime[Context]) -> Command:
        """Investigate: the researcher searches the logs, IP intel, past incidents and MITRE ATT&CK, and returns
        its findings. Pass the alert text verbatim, or one specific follow-up question."""
        # runtime typed with Context: a bare ToolRuntime declares context None, and pydantic warns on the real one
        result = await researcher.ainvoke({"messages": [HumanMessage(task)]})
        return Command(update={
            "subagent_messages": result["messages"],
            "messages": [ToolMessage(result["messages"][-1].text, tool_call_id=runtime.tool_call_id)],
        })

    @tool(return_direct=True)
    async def write_report(runtime: ToolRuntime[Context]) -> Command:
        """Write the final report from all research findings so far. Call it last: its output ends the triage."""
        # findings come from state, not from a tool argument: the supervisor never retypes (or edits) them
        findings = "\n\n".join(m.text for m in runtime.state["messages"]
                               if m.type == "tool" and m.name == "research")
        messages, new = [HumanMessage(f"Findings:\n\n{findings}")], []
        for _ in range(MAX_REGROUNDS + 1):
            result = await writer.ainvoke({"messages": messages})
            messages = result["messages"]
            # a resend's reply to the note goes, as in GroundingCheck (2026-12-28 CI trace: it named the IDs again)
            if (body := report_body(messages)) is not None:
                messages = [*messages[:-1], messages[-1].model_copy(update={"content": body})]
            # the writer can't search, so any ID the researcher didn't retrieve was added or garbled in writing
            checked = [*runtime.state["subagent_messages"], messages[-1]]
            g = grounding(checked)
            bad = sorted(g["unretrieved_ids"] | g["unsourced_links"])
            no_line = not TECHNIQUES_LINE.search(messages[-1].text)
            no_history = missing_history(checked)
            if not bad and not no_line and not no_history:
                break
            messages = [*messages, HumanMessage(GROUNDING_NOTE + (
                f" Your report names {', '.join(bad)}, which are not in the findings. Remove them "
                "(describe the behaviour in words if needed)." if bad else "") + (
                f" {HISTORY_NOTE}" if no_history else "") + (
                " Your report has no closing TECHNIQUES line on a line of its own." if no_line else "")
                + " Send the whole report again, ending with the TECHNIQUES line.")]
        else:
            # out of resends: drop the unanswered note; code cuts the IDs the writer still added
            messages = [*messages[:-2], messages[-2].model_copy(update={"content": redact(messages[-2].text, set(bad))})]
        return Command(update={
            "subagent_messages": messages,
            "messages": [ToolMessage(messages[-1].text, tool_call_id=runtime.tool_call_id)],
        })

    return create_agent(model, [research, write_report], system_prompt=SUPERVISOR, state_schema=SupervisorState,
                        middleware=[AnthropicPromptCachingMiddleware(), call_cap(SUPERVISOR_MODEL_CALLS)])


if __name__ == "__main__":
    assert RESEARCHER != SYSTEM and "report writer" in RESEARCHER and "TECHNIQUES:" in RESEARCHER
    msgs = [AIMessage("", tool_calls=[{"name": "research", "args": {"task": "x"}, "id": "1"}])]
    result = {"subagent_messages": [HumanMessage("x"), AIMessage("findings")],
              "messages": [*msgs, ToolMessage("REPORT", tool_call_id="1", name="write_report")]}
    t = transcript(result)
    assert t[0].text == "x" and t[-1].text == "REPORT", t
    assert transcript({"messages": [AIMessage("single")]})[-1].text == "single"  # single agent: unchanged

    # a capped subagent's error isn't swallowed by the supervisor's tool call: it reaches the pipeline's triage node,
    # which re-raises it as a RuntimeError (not retried)
    import asyncio

    from langchain.agents.middleware.model_call_limit import ModelCallLimitExceededError
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel

    class Fake(GenericFakeChatModel):
        def bind_tools(self, tools, **kw):
            return self

    @tool
    def lookup_ip(ip: str) -> str:
        """stub"""
        return "unknown"
    loop = (AIMessage("", tool_calls=[{"name": "lookup_ip", "args": {"ip": "x"}, "id": f"i{n}"}]) for n in range(99))
    inner = create_agent(Fake(messages=loop), [lookup_ip], middleware=[call_cap(5)])

    @tool
    async def research(task: str) -> str:
        """stub"""
        return (await inner.ainvoke({"messages": [HumanMessage(task)]}))["messages"][-1].text
    plan = iter([AIMessage("", tool_calls=[{"name": "research", "args": {"task": "t"}, "id": "o1"}]), AIMessage("x")])
    outer = create_agent(Fake(messages=plan), [research], middleware=[call_cap(SUPERVISOR_MODEL_CALLS)])
    try:
        asyncio.run(outer.ainvoke({"messages": [HumanMessage("go")]}))
        raise AssertionError("the subagent's cap error was swallowed")
    except ModelCallLimitExceededError:
        pass
    print("ok")
