"""Week 5 handoffs: researcher and writer as two roles of ONE agent, switched by a state variable.

    researcher (log/IP tools, ATT&CK, past incidents) ──hand_off_to_writer──▶ writer (no investigation tools)
               ▲                                                                 │
               └──────────────────────────hand_back_to_researcher───────────────┘

The supervisor (supervisor.py) runs each subagent in its own context and passes text between them. Here there is one
conversation: a handoff tool sets `active`, and HandoffMiddleware gives the next model call that role's prompt and
tools. The writer sees everything the researcher did (tool calls and results), so nothing is copied or retyped and
no coordinator model sits in between. This is the docs' recommended handoffs shape ("single agent with middleware").

Swap it in with TRIAGE=handoffs. Self-check (no model calls): uv run python 05-multi-agent/handoffs.py
"""
from typing import NotRequired

from langchain.agents import AgentState, create_agent
from langchain.agents.middleware import AgentMiddleware
from langchain.chat_models import init_chat_model
from langchain.messages import SystemMessage, ToolMessage
from langchain.tools import ToolRuntime, tool
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware
from langgraph.types import Command

from agent import MODEL, SYSTEM, TRIAGE_MODEL_CALLS, GroundingCheck, call_cap
from memory import Context, search_past_incidents
from supervisor import _REPORT

RESEARCHER = SYSTEM.replace(_REPORT, (
    "When the investigation is complete, call hand_off_to_writer. The writer sees this whole conversation,\n"
    "including your tool results, so don't restate the evidence: pass only what you mapped and why."))

# Own prompt, not supervisor.WRITER: that one says "copy the findings' TECHNIQUES line", and here there are no findings.
# The first paragraph is the fix for role confusion: in one shared conversation, the writer took the researcher's
# assistant turns (calling hand_off_to_writer, a tool it doesn't have) as its own and told the reader about it.
HANDOFF_WRITER = """You are now the report writer. The assistant turns above were the researcher role, which had
investigation tools you don't have; that is expected. Don't mention tools, roles or the handoff in the report.
The researcher's hand_off_to_writer call lists what it mapped.
Write the final triage report for an on-call engineer from the conversation above:
1. One sentence: what happened.
2. Evidence: the log lines and IPs, quoted exactly from the tool results.
3. Techniques: each technique ID with a one-line justification and its source link, from the search_mitre_attack results.
4. A History line, if search_past_incidents found earlier incidents.
5. Prevent recurrence: the mitigations_for results that fit this case (ID, name, one line on how it applies here).
Use only technique IDs and links that search_mitre_attack returned above, and mitigation IDs that mitigations_for
returned; never add, rename or guess one. Describe anything else in words. Don't recommend blocking or other
incident-response actions. Report only the alert's own activity.
If something the alert asks about was never checked, call hand_back_to_researcher once with one specific question;
otherwise answer with the report itself.
End with one line listing only the technique IDs you mapped, e.g. `TECHNIQUES: T1110.001, T1105` (or `TECHNIQUES: none`)."""


class HandoffState(AgentState):
    active: NotRequired[str]  # "researcher" (the default) or "writer": which role the next model call plays


@tool
def hand_off_to_writer(mapped: str, runtime: ToolRuntime[Context]) -> Command:
    """Hand the investigation to the report writer. Call it once you have checked the alert in the logs and searched
    ATT&CK for every behaviour. `mapped`: each technique ID you mapped with a one-line reason, or "none"."""
    return Command(update={"active": "writer", "messages": [
        ToolMessage("Handed off to the writer.", tool_call_id=runtime.tool_call_id)]})


@tool
def hand_back_to_researcher(question: str, runtime: ToolRuntime[Context]) -> Command:
    """Send the investigation back to the researcher with one specific question it left unanswered."""
    return Command(update={"active": "researcher", "messages": [
        ToolMessage(f"Back to the researcher: {question}", tool_call_id=runtime.tool_call_id)]})


class HandoffMiddleware(AgentMiddleware):
    """Before each model call, swap in the active role's system prompt and tools."""

    state_schema = HandoffState

    def __init__(self, research_tools: list):
        super().__init__()
        names = {t.name for t in research_tools}
        self.roles = {
            "researcher": (RESEARCHER, names | {"hand_off_to_writer"}),
            "writer": (HANDOFF_WRITER, {"hand_back_to_researcher"}),
        }

    def _role(self, request):
        prompt, allowed = self.roles[request.state.get("active", "researcher")]
        # tools are filtered, not rebuilt: every tool is registered with create_agent so its ToolNode can run it
        return request.override(system_message=SystemMessage(prompt),
                                tools=[t for t in request.tools if t.name in allowed])

    def wrap_model_call(self, request, handler):
        return handler(self._role(request))

    async def awrap_model_call(self, request, handler):
        return await handler(self._role(request))


def build_handoffs(tools):
    research_tools = [*tools, search_past_incidents]
    return create_agent(
        init_chat_model(MODEL, model_provider="anthropic"),
        [*research_tools, hand_off_to_writer, hand_back_to_researcher],
        system_prompt=RESEARCHER,  # replaced on every call by HandoffMiddleware; set so the graph has a default
        # one agent does both phases, so it gets the researcher's cap plus room for writing and resends
        middleware=[HandoffMiddleware(research_tools), AnthropicPromptCachingMiddleware(), GroundingCheck(),
                    call_cap(TRIAGE_MODEL_CALLS + 10)],
    )


if __name__ == "__main__":
    from types import SimpleNamespace

    from langchain_core.tools import tool as lc_tool

    @lc_tool
    def grep_log(pattern: str) -> str:
        """stub"""
        return ""

    mw = HandoffMiddleware([grep_log, search_past_incidents])
    all_tools = [grep_log, search_past_incidents, hand_off_to_writer, hand_back_to_researcher]

    class Req(SimpleNamespace):
        def override(self, **kw):
            return Req(**{**vars(self), **kw})

    def seen(active):
        state = {} if active is None else {"active": active}
        r = mw._role(Req(state=state, tools=all_tools, system_message=None))
        return r.system_message.content, sorted(t.name for t in r.tools)

    prompt, names = seen(None)  # no handoff yet: researcher
    assert prompt == RESEARCHER and names == ["grep_log", "hand_off_to_writer", "search_past_incidents"], names
    prompt, names = seen("writer")
    assert prompt == HANDOFF_WRITER and names == ["hand_back_to_researcher"], names
    assert "hand_off_to_writer" in RESEARCHER and "researcher role" in HANDOFF_WRITER
    print("ok")
