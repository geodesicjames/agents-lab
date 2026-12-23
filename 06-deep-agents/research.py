"""Week 6: a deep agent that researches a security topic, plans, writes notes to files and produces a report.

    main agent ──write_todos──▶ plan (one todo per subtopic)
       │
       ├──task("researcher", subtopic)──▶ researcher subagent (log/IP tools, ATT&CK search, mitigations)
       │                                   └─ writes /workspace/notes/<subtopic>.md, returns a short summary
       └──read_file(notes) → write_file(/workspace/report.md) → final answer: summary + report path

Same tools as 05 (ops-mcp, search_mitre_attack, mitigations_for); the harness (create_deep_agent) adds planning,
a filesystem, subagents and summarization, which 05 built by hand or didn't have.

Run: uv run python 06-deep-agents/research.py ["topic"]     (notes and report: 06-deep-agents/workspace/<run>/)
"""
import asyncio
import sys
import uuid
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "05-multi-agent"))  # reuse 05's tools and config

from deepagents import create_deep_agent  # noqa: E402
from deepagents.backends import CompositeBackend, FilesystemBackend, StateBackend  # noqa: E402
from langchain.agents.middleware import TodoListMiddleware  # noqa: E402
from langchain.chat_models import init_chat_model  # noqa: E402
from langchain_core.callbacks import UsageMetadataCallbackHandler  # noqa: E402
from langchain_mcp_adapters.client import MultiServerMCPClient  # noqa: E402
from langchain_mcp_adapters.tools import load_mcp_tools  # noqa: E402

from agent import MCP_SERVERS, MODEL  # noqa: E402
from attack import load_attack_store  # noqa: E402
from tools import make_attack_tool, make_mitigations_tool  # noqa: E402

from agents_lab.usage import usage_lines  # noqa: E402
from grounding import GROUNDING_NOTE, NotesGuard, ReportCheck  # noqa: E402

WORKSPACE = HERE / "workspace"
SKILLS = HERE / "skills"  # SKILL.md folders, the same format Claude Code and the Agent SDK read (Week 7)
TOPIC = ("Brief for the security team on the SSH activity in our logs on 2026-11-24: what happened, "
         "which ATT&CK techniques it matches, and how to prevent it next time.")

SYSTEM = """You lead a security research task and deliver a written brief.
1. Plan: call write_todos with one todo per subtopic (usually 2-4), then work through them, updating their status.
2. Research each subtopic by calling task with the "researcher" subagent and one specific question. The researcher
   saves its notes under /workspace/notes/ and tells you the file name.
3. Read the notes files and the incident-brief skill, then write the brief to /workspace/report.md as the skill says.
4. Answer with a 3-line summary and the report path."""

RESEARCHER = """You research one question about a security incident using the log, IP and ATT&CK tools.
Evidence comes from the tools: quote log lines exactly, name IPs and hosts. Before mapping anything to ATT&CK,
read the attack-mapping skill and follow it.
When done, write your notes to /workspace/notes/<short-kebab-name>.md (findings, evidence, technique IDs with
source links, mitigations) and reply with the file name and a 2-line summary. Your reply is all the lead sees."""


HARNESS_TOOLS = {"ls", "read_file", "write_file", "edit_file", "delete", "glob", "grep", "execute", "task", "write_todos"}


def without_collisions(tools: list) -> list:
    """Rename tools whose names the harness already uses: ops-mcp's read_file shadowed the file tool silently,
    so read_file("/skills/…/SKILL.md") went to ops-mcp and was denied."""
    for t in tools:
        if t.name in HARNESS_TOOLS:
            t.name = f"ops_{t.name}"
    return tools


def build_research_agent(tools, workspace: Path):
    workspace.mkdir(parents=True, exist_ok=True)
    # /workspace/ is real files on disk (to read after the run); everything else (the harness's own offload files)
    # stays in graph state. virtual_mode: paths can't escape root_dir (no "..", no absolute paths outside it)
    # /skills/ is read from the repo, so the skill files stay versioned with the code
    backend = CompositeBackend(default=StateBackend(), routes={
        "/workspace/": FilesystemBackend(root_dir=str(workspace), virtual_mode=True),
        "/skills/": FilesystemBackend(root_dir=str(SKILLS), virtual_mode=True),
    })
    researcher = {
        "name": "researcher",
        "description": "Investigates one specific question with the log, IP and ATT&CK tools, saves notes to "
                       "/workspace/notes/ and returns the file name and a short summary.",
        "system_prompt": RESEARCHER,
        "tools": tools,  # subagents don't inherit the lead's tools
        "skills": ["/skills/attack-mapping/"],  # nor its skills: each agent gets only the skill it needs
        "middleware": [NotesGuard()],  # hop 1: notes may cite only what this researcher's tools returned
    }
    return create_deep_agent(
        model=init_chat_model(MODEL, model_provider="anthropic"),
        tools=[],  # the lead only plans, delegates and writes; research tools are the subagent's
        system_prompt=SYSTEM,
        # write_todos is opt-in since deepagents 0.7; ReportCheck is hop 2: report vs notes and the log
        middleware=[TodoListMiddleware(), ReportCheck(workspace)],
        subagents=[researcher],
        skills=["/skills/incident-brief/"],  # name + description go in the prompt; the body is read when needed
        backend=backend,
    )


async def main(topic: str) -> None:
    attack_tools = await asyncio.to_thread(lambda: [make_attack_tool(load_attack_store()), make_mitigations_tool()])
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        # a fresh folder per run: the lead starts with ls, and an old run's notes would pass for new research
        # seconds alone collide when runs start together (they then overwrite each other's notes): add a random suffix
        workspace = WORKSPACE / f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
        agent = build_research_agent(without_collisions([*await load_mcp_tools(session), *attack_tools]), workspace)
        usage = UsageMetadataCallbackHandler()  # every model call, subagents and summarization included
        async for chunk in agent.astream({"messages": [{"role": "user", "content": topic}]},
                                         {"recursion_limit": 150, "tags": ["week6"], "callbacks": [usage]},
                                         stream_mode="updates", subgraphs=True):
            ns, update = chunk
            for node, value in (update or {}).items():
                for m in (value or {}).get("messages", []) if isinstance(value, dict) else []:
                    who = "researcher" if ns else "lead"
                    for call in getattr(m, "tool_calls", None) or []:
                        print(f"  [{who}] {call['name']}({str(call['args'])[:90]})")
                    if m.type == "tool" and m.text.startswith("Not written"):  # NotesGuard refused a notes write
                        print(f"  [{who}] ✗ notes refused: {m.text[:120]}")
                    if m.type == "human" and m.text.startswith(GROUNDING_NOTE):  # ReportCheck sent the report back
                        print(f"  [{who}] ✗ report sent back: {m.text[:160]}")
                    if m.type == "ai" and not m.tool_calls and not ns:
                        print(f"\n{m.text}")
    print(f"files: {workspace}")
    print(*usage_lines(usage.usage_metadata), sep="\n")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        from langchain_core.tools import tool

        @tool
        def read_file(path: str) -> str:
            """ops-mcp's data-folder reader."""
            return path
        assert [t.name for t in without_collisions([read_file])] == ["ops_read_file"]
        print("ok")
        sys.exit()
    asyncio.run(main(" ".join(sys.argv[1:]) or TOPIC))
