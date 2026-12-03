# START → classify → (route by type)
#                     ├─ ssh_investigate ─┐
#                     ├─ web_investigate ─┼→ assess → (HIGH?) → approve → act → report → END
#                     └─ benign ──────────┘                 └─ no ────────────→ report

import os
import sys
import asyncio
from pathlib import Path
from typing import TypedDict, Annotated, Literal
import operator
from dotenv import load_dotenv
from langchain.chat_models import init_chat_model
from pydantic import BaseModel

from langchain.tools import tool
from langchain.agents import create_agent
from langchain.agents.middleware import HumanInTheLoopMiddleware, ToolRetryMiddleware, SummarizationMiddleware
from langchain_mcp_adapters.client import MultiServerMCPClient

load_dotenv()

model = init_chat_model(os.getenv("MODEL", "claude-sonnet-5-5"), model_provider="anthropic")
DATA = (Path(__file__).parent / "data").resolve()

class AlertType(BaseModel):
    alert_type: Literal["ssh", "web", "benign"]
classifier = model.with_structured_output(AlertType)

class Alerts(TypedDict):
    alert: str
    alert_type: Literal["ssh", "web", "benign"]   
    findings: Annotated[list[str], operator.add]  
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    ips_to_block: list[str]                      
    actions: Annotated[list[str], operator.add]
    report: str

@tool
def block_ip(ip: str, reason: str) -> str:
    """Block an IPv4 address at the firewall. 
    Use only for IPs with clear evidence of malicious activity. Requires human approval."""
    with open(DATA / "blocklist.txt", "a") as f:
        f.write(f"{ip}: {reason}\n")
    return f"IP {ip} blocked for reason: {reason}"    

def build_agent(mcp_tools):
    return create_agent(
        model=model,
        tools=[block_ip, *mcp_tools],
        system_prompt=SYSTEM,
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
            )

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

if __name__ == "__main__":
    asyncio.run(main())    