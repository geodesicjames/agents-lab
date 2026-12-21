import os
import sys
from pathlib import Path

from langchain.tools import tool
from langchain.agents import create_agent
from langgraph.checkpoint.memory import InMemorySaver
from langchain.agents.middleware import HumanInTheLoopMiddleware, ToolRetryMiddleware, SummarizationMiddleware
from langgraph.types import Command
from langchain_core.callbacks import UsageMetadataCallbackHandler
from agents_lab.usage import usage_lines
from agents_lab.strict import StrictToolsMiddleware
from agents_lab.report import Report
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware

import asyncio
from langchain_mcp_adapters.client import MultiServerMCPClient

from dotenv import load_dotenv

load_dotenv()

MODEL = os.getenv("MODEL", "claude-haiku-5-5")
DATA = (Path(__file__).parent / "data").resolve()
MAX_STEPS = 10

SYSTEM = """You are a security analyst assistant. Investigate using the tools.
Base every claim on tool output; cite log lines. If evidence is missing, say so.
Finish with the report: the verdict, the overall severity, and every action, marked done if a tool
already did it in this run and to_do if a person still has to."""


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

def build_agent(mcp_tools):
    return create_agent(
        model=MODEL,
        tools=[block_ip, *mcp_tools],
        system_prompt=SYSTEM,
        response_format=Report,  # final answer: a validated Report in result["structured_response"]
        middleware=[
            HumanInTheLoopMiddleware(interrupt_on={
                "block_ip": {"allowed_decisions": ["approve", "edit", "reject"]},
                "grep_log": False, "lookup_ip": False, "read_file": False, 
            }),
            ToolRetryMiddleware(
                max_retries=2, 
                tools=["lookup_ip"],
                on_failure="continue",
            ),
            SummarizationMiddleware(
                MODEL,
                trigger=[("messages", 10), ("tokens",10000)],
                keep=("messages", 4),
            ),
            StrictToolsMiddleware(),  # API guarantees tool inputs match each schema (see agents_lab.strict)
            AnthropicPromptCachingMiddleware(),  # each step resends tools + system + history: read them from cache

        ],
        checkpointer=InMemorySaver(),
    )

async def main():
    # One entry per server; the server provides all of its tools.
    client = MultiServerMCPClient({
        "ops": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(Path(__file__).parent / "server.py")],
        },
    })

    tools = await client.get_tools()
    # Pass `tools` into a LangChain/LangGraph agent
    print(f"Loaded tools: {[t.name for t in tools]}")
    agent = build_agent(tools)

    question = " ".join(sys.argv[1:]) or "Review last night's logs and block attacker IPs."

    usage = UsageMetadataCallbackHandler()  # every model call in the run, summarization included
    config = {"configurable": {"thread_id": "1"}, "callbacks": [usage]}

    result =await agent.ainvoke({"messages": [{"role": "user", "content": question}]},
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
            else:  # edit not built yet: treat anything else as a reject
                decisions.append({"type": "reject", "message": "Edit is not implemented yet."})  # edit: exercise for you, e.g. prompt for a new IP
                ...
        result = await agent.ainvoke(Command(resume={"decisions": decisions}),
                              config=config, version="v2")

    #print(result.value["messages"][-1]["content"])
    for m in result.value["messages"]:
        m.pretty_print()
    print(result.value["structured_response"].model_dump_json(indent=2))
    print(*usage_lines(usage.usage_metadata), sep="\n")

if __name__ == "__main__":
    asyncio.run(main())