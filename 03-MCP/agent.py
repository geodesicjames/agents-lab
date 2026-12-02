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

import asyncio
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain.mcp import MCPAdapter

import anthropic
from dotenv import load_dotenv
from langsmith.wrappers import wrap_anthropic

load_dotenv()

MODEL = os.getenv("MODEL", "claude-sonnet-5-5")
DATA = (Path(__file__).parent / "data").resolve()
MAX_STEPS = 10

# wrap_anthropic sends every model call to LangSmith as a trace span.
client = wrap_anthropic(anthropic.Anthropic())

SYSTEM = """You are a security analyst assistant. Investigate using the tools.
Base every claim on tool output; cite log lines. If evidence is missing, say so.
Finish with a calling submit_report function to generate a json report in json format : 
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
    Use only for IPs with clear evidence of malicious activity. Requires human approval."""
    with open(DATA / "blocklist.txt", "a") as f:
        f.write(f"{ip}: {reason}\n")
    return f"IP {ip} blocked for reason: {reason}"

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
    return safe



def build_agent(mcp_tools):
    return create_agent(
        model=MODEL,
        tools=[block_ip, read_file, check_env_file, *mcp_tools],
        system_prompt=SYSTEM,
        middleware=[
            HumanInTheLoopMiddleware(interrupt_on={
                "block_ip": {"allowed_decisions": ["approve", "edit", "reject"]},
                "grep_log": False, "lookup_ip": False, "read_file": False, "count_by_ip": False,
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
            )

        ],
        checkpointer=InMemorySaver(),
    )

async def main():
    config = {
        "mcpServers": {
            "grep_log": {
                "transport": "stdio",
                "command": sys.executable,
                "args": ["./math_server.py"],
                
            },
            "lookup_ip": {
                "transport": "stdio",
                "command": sys.executable,
                "url": "http://localhost:8000/sse",
                "transport": "sse",
            },
            "lookup_failed_attempts_by_ip": {
                "transport": "stdio",
                "command": sys.executable,
                "url": "http://localhost:8000/sse",
                "transport": "sse",
            }
            
        }
    }

    async with MCPAdapter(config) as adapter:
        tools = await adapter.list_tools()
    # Pass `tools` into a LangChain/LangGraph agent
    print(f"Loaded tools: {[t.name for t in tools]}")
    agent = build_agent(tools)

    question = " ".join(sys.argv[1:]) or "Review last night's logs and block attacker IPs."

    config = {"configurable": {"thread_id": "1"}}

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
            else:  # edit: exercise for you, e.g. prompt for a new IP
                ...
        result = agent.invoke(Command(resume={"decisions": decisions}),
                              config=config, version="v2")

    #print(result.value["messages"][-1]["content"])
    for m in result.value["messages"]:
        m.pretty_print()

if __name__ == "__main__":
    asyncio.run(main())