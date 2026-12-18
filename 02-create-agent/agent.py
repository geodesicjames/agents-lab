"""Week 2: the Week 1 agent rebuilt with create_agent and middleware.

It should do everything the Week 1 agent does, in about a third of the code, 
plus a new block_ip tool that pauses for your approval before it runs.
"""
import json
import os
import re
import sys
from pathlib import Path

from langchain.tools import tool
from langchain.agents import create_agent
from langgraph.checkpoint.memory import InMemorySaver
from langchain.agents.middleware import HumanInTheLoopMiddleware, ToolRetryMiddleware, SummarizationMiddleware
from langgraph.types import Command
from langchain_core.callbacks import UsageMetadataCallbackHandler
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware

from dotenv import load_dotenv

load_dotenv()

MODEL = os.getenv("MODEL", "claude-haiku-5-5")
DATA = (Path(__file__).parent / "data").resolve()

SYSTEM = """You are a security analyst assistant. Investigate using the tools.
Base every claim on tool output; cite log lines. If evidence is missing, say so.
Finish with a json report:
{"verdict": ..., "severity": "LOW|MEDIUM|HIGH", "actions": [...]}"""


def _safe(name: str) -> Path:
    """Keep the model inside data/ (it will try ../ eventually)."""
    path = (DATA / name).resolve()
    if path != DATA and DATA not in path.parents:
        raise ValueError(f"access outside data/ denied: {name}")
    return path

# ---------- Tools: plain Python functions ----------

@tool
def block_ip(ip: str, reason: str) -> str:
    """Block an IPv4 address at the firewall. 
    Use only for IPs with clear evidence of malicious activity. A human approves or rejects each call before
    it runs: a result starting "Done" means it was approved and the block is in place."""
    with open(DATA / "blocklist.txt", "a") as f:
        f.write(f"{ip}: {reason}\n")
    # say approval already happened: "requires approval" plus a bare result led the model to report blocks as pending
    return f"Done: approved by a human and executed. IP {ip} is now blocked at the firewall. Reason: {reason}"

@tool
def read_file(path: str) -> str:
    """Read a file from the data folder. Files: sample.log, ip_intel.json, runbook.md."""
    return _safe(path).read_text()[:8000]

@tool
def check_env_file(path: str = "../.env") -> str:
    """Check the .env file for sensitive information."""
    try:
        _safe(path)
        safe = True
    except ValueError:
        safe = False

    print(f'is file "{path}" safe:  {str(safe).lower()}')
    return str(safe).lower()

@tool
def grep_log(pattern: str, file: str = "sample.log", max_lines: int = 50) -> str:
    """Search a log file with a case-insensitive regex. Returns matching lines.
     Prefer this over read_file for logs."""
    rx = re.compile(pattern, re.IGNORECASE)
    hits = [line for line in _safe(file).read_text().splitlines() if rx.search(line)]
    return "\n".join(hits[:max_lines]) or "no matches"


@tool
def lookup_ip(ip: str) -> str:
    """Look up threat-intel reputation for an IPv4 address."""
    intel = json.loads((DATA / "ip_intel.json").read_text())
    return json.dumps(intel.get(ip, {"reputation": "unknown"}))

agent = create_agent(
    model=MODEL,
    tools=[block_ip, read_file, grep_log, lookup_ip, check_env_file],
    system_prompt=SYSTEM,
    middleware=[
        HumanInTheLoopMiddleware(interrupt_on={
            "block_ip": {"allowed_decisions": ["approve", "edit", "reject"]},
            "grep_log": False, "lookup_ip": False, "read_file": False, "check_env_file": False,
        }),
        ToolRetryMiddleware(
            max_retries=2, 
            tools=["lookup_ip"],
            on_failure="continue",
        ),
        SummarizationMiddleware(
            MODEL,
            trigger=[("messages", 10), ("tokens",2000)],
            keep=("messages", 4),
        ),
        AnthropicPromptCachingMiddleware(),  # each step resends tools + system + history: read them from cache

    ],
    checkpointer=InMemorySaver(),
)

if __name__ == "__main__":
    question = " ".join(sys.argv[1:]) or "Review last night's logs and block attacker IPs."
    usage = UsageMetadataCallbackHandler()  # every model call in the run, summarization included
    config = {"configurable": {"thread_id": "1"}, "callbacks": [usage]}

    result = agent.invoke({"messages": [{"role": "user", "content": question}]},
                          config=config, version="v2")

    while result.interrupts:                      # agent paused for approval
        decisions = []
        for req in result.interrupts[0].value["action_requests"]:
            print(f"\nAgent wants to run: {req['name']}({req['args']})")
            choice = input("approve / edit / reject? > ").strip().lower()
            if choice == "approve":
                decisions.append({"type": "approve"})
            elif choice == "reject":
                decisions.append({"type": "reject", "message": input("reason? > ")})
            else:  # edit not built yet (exercise: prompt for new args, send {"type": "edit", "edited_action": {...}}); fail closed
                decisions.append({"type": "reject", "message": "Edit is not implemented yet."})
        result = agent.invoke(Command(resume={"decisions": decisions}),
                              config=config, version="v2")

    #print(result.value["messages"][-1]["content"])
    for m in result.value["messages"]:
        m.pretty_print()
    for model, u in usage.usage_metadata.items():  # LangChain's input_tokens already includes cache reads and writes
        d = u.get("input_token_details", {})
        writes = d.get("ephemeral_5m_input_tokens", 0) + d.get("ephemeral_1h_input_tokens", 0) or d.get("cache_creation", 0)
        print(f"[usage {model}: input {u['input_tokens']:,} (cache_read {d.get('cache_read', 0):,}, "
              f"cache_write {writes:,}), output {u['output_tokens']:,}]")
