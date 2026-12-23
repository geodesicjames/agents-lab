"""Week 7: the Week 6 research agent rebuilt on the Claude Agent SDK (Claude Code's harness as a library).

    lead (ClaudeSDKClient) ──Task──▶ researcher (AgentDefinition: ops MCP + ATT&CK tools, attack-mapping skill)
       │                               └─ Write notes/<name>.md (PreToolUse hook: IDs must come from its ATT&CK calls)
       └─ Read notes, Skill incident-brief, Write report.md (Stop hook: report vs notes and the log)

Same tools, prompts, skills and grounding checks as 06; only the harness changes:
  06 deepagents                      07 Agent SDK
  create_deep_agent                  ClaudeSDKClient + ClaudeAgentOptions
  task + subagents=[{...}]           Task tool + agents={"researcher": AgentDefinition(...)}
  langchain-mcp-adapters             mcp_servers: ops-mcp over stdio, ATT&CK tools as an in-process SDK server
  CompositeBackend /workspace/       cwd = a fresh run folder; a PreToolUse hook keeps file tools inside it
  NotesGuard (wrap_tool_call)        PreToolUse hook on Write|Edit, deny with a reason
  ReportCheck (after_model)          Stop hook, decision "block" with a reason
  skills=[...]                       a local plugin (soc-plugin/) whose skills/ links to 06's
  Summarization/FilesystemMiddleware the CLI's own compaction and large-result handling (not tuned here)

Run: uv run python 07-agent-sdk/research.py ["topic"] [--log large.log]   (files: 07-agent-sdk/workspace/<run>/)
"""
import argparse
import asyncio
import re
import sys
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT / "05-multi-agent"), str(ROOT / "06-deep-agents")]  # reuse 05's tools, 06's checks

from claude_agent_sdk import (  # noqa: E402
    AgentDefinition, AssistantMessage, ClaudeAgentOptions, ClaudeSDKClient, HookMatcher, ResultMessage,
    ToolUseBlock, create_sdk_mcp_server, tool,
)

from agent import MAX_REGROUNDS, MCP_SERVERS, MODEL  # noqa: E402  (agent.py loads .env)
from langsmith.integrations.claude_agent_sdk import configure_claude_agent_sdk  # noqa: E402
from grounding import ReportCheck, unsupported  # noqa: E402
import make_log  # noqa: E402

WORKSPACE = HERE / "workspace"
PLUGIN = HERE / "soc-plugin"  # skills/ -> ../../06-deep-agents/skills: one copy of each SKILL.md for both harnesses
TOPIC = ("Brief for the security team on the SSH activity in our logs on 2026-11-24: what happened, "
         "which ATT&CK techniques it matches, and how to prevent it next time.")
LONG_TOPIC = ("Brief for the security team on every security incident in {log} on 2026-11-24 (pass file=\"{log}\" "
              "to the log tools): what happened, which ATT&CK techniques each matches, and how to prevent it.")

# 06's prompts with the SDK's tool names; there is no todo tool in this harness, so the plan goes in a file
SYSTEM = """You lead a security research task and deliver a written brief. Your working folder is {ws}.
1. Plan: write {ws}/plan.md with one line per subtopic (usually 2-4), then work through them.
   For a brief on a whole log, split by log source, one research task each, so no source goes unread:
   authentication (sshd, sudo), web server requests (nginx), and scheduled jobs and system services (cron, systemd).
2. Research each subtopic with the Task tool and the "researcher" agent, one specific question each. The researcher
   saves its notes under {ws}/notes/ and tells you the file name.
3. Read the notes files and the incident-brief skill, then write the brief to {ws}/report.md as the skill says.
4. Answer with a 3-line summary and the report path."""

RESEARCHER = """You research one question about a security incident using the log, IP and ATT&CK tools.
Evidence comes from the tools: quote log lines exactly, name IPs and hosts. Before mapping anything to ATT&CK,
read the attack-mapping skill and follow it.
When done, write your notes to {ws}/notes/<short-kebab-name>.md (findings, evidence, technique IDs with source links,
mitigations) and reply with the file name and a 2-line summary. Your reply is all the lead sees."""

FILE_TOOLS = ("Read", "Write", "Edit")
# the researcher's tools by full name (mcp__<server>__<tool>): MCP names are namespaced, so ops-mcp's read_file can't
# shadow the built-in Read the way it shadowed deepagents' read_file in 06
RESEARCH_TOOLS = [*FILE_TOOLS, "Skill", *(f"mcp__ops__{t}" for t in ("grep_log", "lookup_ip",
                  "lookup_failed_attempts_by_ip", "read_file")), "mcp__attack__search_mitre_attack",
                  "mcp__attack__mitigations_for"]
MCP_PREFIX = re.compile(r"^mcp__[^_]+__")
# every ClaudeSDKClient (and SDK MCP tool) created after this is traced in LangSmith: root run, model turns, tools
configure_claude_agent_sdk(tags=["week7"])


def short(name: str) -> str:
    """mcp__attack__search_mitre_attack -> search_mitre_attack, so counts match 06's tool names."""
    return MCP_PREFIX.sub("", name)


def inside(path: str, root: Path) -> bool:
    p = Path(path) if Path(path).is_absolute() else root / path
    return p.resolve().is_relative_to(root.resolve())


def attack_server(sources: dict[str, list[str]]):
    """05's two LangChain tools as an in-process MCP server. Every result is kept in `sources`, so the notes hook can
    check IDs against what the ATT&CK tools actually returned in this run."""
    from attack import load_attack_store
    from tools import make_attack_tool, make_mitigations_tool

    search, mitigations = make_attack_tool(load_attack_store()), make_mitigations_tool()

    def wrap(lc_tool, arg: str):
        @tool(lc_tool.name, lc_tool.description, {arg: str})
        async def run(args):
            # .func, not .invoke: invoke() would trace a second, detached LangChain run per call in LangSmith; the
            # SDK integration already traces this tool inside the conversation
            text = await asyncio.to_thread(lc_tool.func, args[arg])
            sources[lc_tool.name].append(text)
            return {"content": [{"type": "text", "text": text}]}
        return run

    return create_sdk_mcp_server("attack", tools=[wrap(search, "query"), wrap(mitigations, "technique_id")])


def make_hooks(workspace: Path, log: Path, sources: dict[str, list[str]], stats: Counter) -> dict:
    notes, report_check = workspace / "notes", ReportCheck(workspace, log)

    def deny(reason: str) -> dict:
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                       "permissionDecisionReason": reason}}

    async def guard_files(data, tool_use_id, context):
        """File tools stay in the run folder (06 had virtual_mode for this); skills are read through the Skill tool."""
        path = data["tool_input"].get("file_path", "")
        if not inside(path, workspace):
            stats["path_denials"] += 1
            return deny(f"Only files under {workspace} can be used (read skills with the Skill tool).")
        if data["tool_name"] in ("Write", "Edit") and inside(path, notes):
            text = data["tool_input"].get("content") or data["tool_input"].get("new_string") or ""
            # shortcut: sources are per run, not per researcher as in 06 (the tool wrapper can't see agent_id);
            # an ID one researcher retrieved passes in another's notes, which is still grounded in a tool result
            if bad := unsupported(text, " ".join(sources["search_mitre_attack"]), " ".join(sources["mitigations_for"])):
                stats["refusals"] += 1
                return deny(f"Not written: the notes name {', '.join(sorted(bad))}, which search_mitre_attack "
                            "(techniques) or mitigations_for (mitigations) did not return in this investigation. "
                            "Look it up, or remove the ID or link and describe it in words, then write the file again.")
        return {}

    async def foreground(data, tool_use_id, context):
        """Run researchers in the foreground. With run_in_background left out, the CLI launched them async (whatever
        AgentDefinition.background says); the lead then ended its turn to wait, and the Stop hook found no report."""
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                                       "updatedInput": {**data["tool_input"], "run_in_background": False}}}

    async def check_report(data, tool_use_id, context):
        """The lead is about to stop: send the report back if it cites outside the notes or misquotes the log."""
        if data.get("background_tasks"):  # waiting for subagents, not finishing: nothing to check yet
            return {}
        if stats["regrounds"] >= MAX_REGROUNDS or not (found := report_check.problems()):
            return {}
        stats["regrounds"] += 1
        reason = " ".join(found).replace("/workspace/", f"{workspace}/")  # 06's messages use its virtual paths
        return {"decision": "block", "reason": reason + f" Fix {workspace}/report.md, then answer again."}

    return {"PreToolUse": [HookMatcher(matcher="|".join(FILE_TOOLS), hooks=[guard_files]),
                           HookMatcher(matcher="Agent|Task", hooks=[foreground])],
            "Stop": [HookMatcher(hooks=[check_report])]}


def as_usage_metadata(model_usage: dict) -> dict:
    """The CLI's per-model usage in LangChain's usage_metadata shape, so 05's usage()/usd() and 06's
    usage_lines() price both harnesses the same way (input_tokens includes cache reads and writes there)."""
    out = {}
    for model, u in (model_usage or {}).items():
        read, w5, w1 = (u.get("cacheReadInputTokens", 0), u.get("cacheCreationEphemeral5mInputTokens", 0),
                        u.get("cacheCreationEphemeral1hInputTokens", 0))
        if not (w5 or w1):
            w5 = u.get("cacheCreationInputTokens", 0)
        inp = u["inputTokens"] + read + w5 + w1
        out[model] = {"input_tokens": inp, "output_tokens": u["outputTokens"], "total_tokens": inp + u["outputTokens"],
                      "input_token_details": {"cache_read": read, "ephemeral_5m_input_tokens": w5,
                                              "ephemeral_1h_input_tokens": w1}}
    return out


async def run(topic: str, log: str = "sample.log", verbose: bool = True, **_) -> dict:
    """One research run; returns the same keys as 06's research.run(), so 06's compare.py scores both harnesses."""
    say = print if verbose else (lambda *a, **k: None)
    log_path = make_log.DATA / log
    if log == make_log.OUT.name and not log_path.exists():
        log_path.write_text(make_log.build())
    workspace = WORKSPACE / f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
    (workspace / "notes").mkdir(parents=True)
    sources, stats, calls, sizes = {"search_mitre_attack": [], "mitigations_for": []}, Counter(), Counter(), []
    ops = {"type": "stdio", "command": MCP_SERVERS["ops"]["command"], "args": MCP_SERVERS["ops"]["args"]}
    options = ClaudeAgentOptions(
        model=MODEL,
        system_prompt=SYSTEM.format(ws=workspace),  # a plain string replaces Claude Code's own system prompt
        tools=[*FILE_TOOLS, "Task", "Skill"],  # the built-ins the lead sees; without this, all of Claude Code's
        allowed_tools=[*RESEARCH_TOOLS, "Task"],  # NOTE: the lead can call the MCP tools too (06's lead had none)
        permission_mode="dontAsk",  # anything not allowed above is denied, never prompted
        setting_sources=[],  # isolation: no ~/.claude or project settings, hooks, CLAUDE.md or user plugins
        strict_mcp_config=True,  # only the servers below, not .mcp.json or user MCP config
        mcp_servers={"ops": ops, "attack": attack_server(sources)},
        agents={"researcher": AgentDefinition(
            description="Investigates one specific question with the log, IP and ATT&CK tools, saves notes to "
                        f"{workspace}/notes/ and returns the file name and a short summary.",
            prompt=RESEARCHER.format(ws=workspace), tools=RESEARCH_TOOLS, skills=["soc:attack-mapping"],
            model=MODEL,
            background=False)},  # not enough on its own: see the foreground() hook
        wait_for_background_agents=True,  # backstop: receive_response() reads until Claude is idle
        plugins=[{"type": "local", "path": str(PLUGIN)}],
        skills=["soc:incident-brief", "soc:attack-mapping"],
        hooks=make_hooks(workspace, log_path, sources, stats),
        cwd=str(workspace),
        max_turns=60,
        # don't save each run as a Claude Code session under ~/.claude/projects/; LangSmith holds the trace
        extra_args={"no-session-persistence": None},
    )
    result, seen = None, set()
    async with ClaudeSDKClient(options) as client:
        await client.query(topic)
        async for m in client.receive_response():
            if isinstance(m, AssistantMessage):
                who = "researcher" if m.parent_tool_use_id else "lead"
                if m.usage and m.message_id not in seen:  # the CLI sends one AssistantMessage per content block
                    seen.add(m.message_id)
                    sizes.append(sum(m.usage.get(k, 0) for k in
                                     ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")))
                for b in m.content:
                    if isinstance(b, ToolUseBlock):
                        calls[short(b.name)] += 1
                        say(f"  [{who}] {short(b.name)}({str(b.input)[:90]})")
            elif isinstance(m, ResultMessage):
                result = m
                say(f"\n{m.result}")
    return {"workspace": workspace, "log": log_path, "usage": as_usage_metadata(result.model_usage if result else {}),
            "sizes": sizes, "calls": calls, "regrounds": stats["regrounds"], "refusals": stats["refusals"],
            "path_denials": stats["path_denials"], "cli_cost": result.total_cost_usd if result else None,
            "turns": result.num_turns if result else 0}


async def main(topic: str, log: str) -> None:
    from agents_lab.usage import usage_lines
    from research import score  # 06's research.py (06-deep-agents is on sys.path; this file runs as __main__)

    r = await run(topic, log)
    print(f"files: {r['workspace']}")
    print(f"model calls: {len(r['sizes'])}, largest input {max(r['sizes'], default=0):,} tokens; "
          f"notes refused {r['refusals']}, report sent back {r['regrounds']}, paths denied {r['path_denials']}")
    if log != "sample.log":
        print(score(r["workspace"] / "report.md"))
    print(*usage_lines(r["usage"]), sep="\n")
    print(f"[CLI's own estimate: ${r['cli_cost']:.4f}]" if r["cli_cost"] is not None else "")


def selfcheck() -> None:
    assert short("mcp__attack__search_mitre_attack") == "search_mitre_attack"
    assert short("mcp__ops__read_file") == "read_file" and short("Write") == "Write"
    ws = Path("/tmp/ws")
    assert inside("/tmp/ws/notes/a.md", ws) and inside("notes/a.md", ws)
    assert not inside("/tmp/ws/../etc/passwd", ws) and not inside("/home/x/.env", ws)
    u = as_usage_metadata({"m": {"inputTokens": 10, "outputTokens": 5, "cacheReadInputTokens": 100,
                                 "cacheCreationInputTokens": 50, "cacheCreationEphemeral5mInputTokens": 50}})
    assert u["m"]["input_tokens"] == 160 and u["m"]["input_token_details"]["ephemeral_5m_input_tokens"] == 50

    async def hooks_check():
        import tempfile
        w = Path(tempfile.mkdtemp())
        (w / "notes").mkdir()
        sources, stats = {"search_mitre_attack": ["T1110.001 Password Guessing"], "mitigations_for": []}, Counter()
        h = make_hooks(w, make_log.DATA / "sample.log", sources, stats)
        guard, stop, fg = h["PreToolUse"][0].hooks[0], h["Stop"][0].hooks[0], h["PreToolUse"][1].hooks[0]
        out = await fg({"tool_name": "Agent", "tool_input": {"prompt": "q", "subagent_type": "researcher"}}, "t", None)
        assert out["hookSpecificOutput"]["updatedInput"] == {"prompt": "q", "subagent_type": "researcher",
                                                             "run_in_background": False}
        assert await stop({"background_tasks": [{"id": "a"}]}, None, None) == {}  # still waiting: no check
        write = lambda path, text: {"tool_name": "Write", "tool_input": {"file_path": str(path), "content": text}}
        assert await guard(write(w / "notes/a.md", "T1110.001"), "t", None) == {}
        out = await guard(write(w / "notes/a.md", "T1190"), "t", None)
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny" and "T1190" in out["hookSpecificOutput"][
            "permissionDecisionReason"]
        assert (await guard(write("/etc/x", "hi"), "t", None))["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert await guard(write(w / "report.md", "T1190"), "t", None) == {}  # the report is the Stop hook's job
        assert (await stop({}, None, None))["decision"] == "block"  # no report.md yet
        (w / "report.md").write_text("no IDs here")
        assert await stop({}, None, None) == {} and stats == Counter(refusals=1, path_denials=1, regrounds=1)
    asyncio.run(hooks_check())
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
        sys.exit()
    parser = argparse.ArgumentParser()
    parser.add_argument("topic", nargs="*")
    parser.add_argument("--log", default="sample.log", help="log file in 03-MCP/data; large.log = the long task")
    a = parser.parse_args()
    asyncio.run(main(" ".join(a.topic) or (TOPIC if a.log == "sample.log" else LONG_TOPIC.format(log=a.log)), a.log))
