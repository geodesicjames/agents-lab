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
from langgraph.checkpoint.memory import InMemorySaver
from langchain.agents.middleware import HumanInTheLoopMiddleware, ToolRetryMiddleware, SummarizationMiddleware
from langchain_mcp_adapters.client import MultiServerMCPClient

load_dotenv()
MODEL = os.getenv("MODEL", "claude-sonnet-5-5")
model = init_chat_model( MODEL, model_provider="anthropic")
DATA = (Path(__file__).parent.parent / "03-MCP" / "data").resolve()


SYSTEM = """You are a security analyst assistant. Investigate using the tools.
Base every claim on tool output; cite log lines. If evidence is missing, say so.
Finish by generating a json report that covers all findings and verdicts:
{"verdict": ..., "severity": "LOW|MEDIUM|HIGH", "actions": [...]}"""

class AlertType(BaseModel):
    alert_type: Literal["ssh", "web", "benign"]
classifier = model.with_structured_output(AlertType, method="json_schema")

class Alerts(TypedDict):
    alert: str
    alert_type: Literal["ssh", "web", "benign"]   
    findings: Annotated[list[str], operator.add]  
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    ips_to_block: list[str]                      
    actions: Annotated[list[str], operator.add]
    report: str

def block_ip(ip: str, reason: str) -> str:
    """Block an IPv4 address at the firewall. 
    Use only for IPs with clear evidence of malicious activity. Requires human approval."""
    with open(DATA / "blocklist.txt", "a") as f:
        f.write(f"{ip}: {reason}\n")
    return f"IP {ip} blocked for reason: {reason}"    

WEB_SYSTEM = """You investigate web server alerts. Use the tools to find suspicious
requests in sample.log (nginx lines) and check the reputation of the source IPs.
Report what you found, citing log lines. Do not recommend a severity; another
step decides that."""

def build_web_agent(mcp_tools):
    by_name = {t.name: t for t in mcp_tools}
    return create_agent(
        model=model,
        tools=[by_name["grep_log"], by_name["read_file"], by_name["lookup_ip"]],
        system_prompt=WEB_SYSTEM,
        middleware=[
            ToolRetryMiddleware(max_retries=2, tools=["lookup_ip"], on_failure="continue"),
        ],
    )

async def main():
    # One entry per server; the server provides all of its tools.
    client = MultiServerMCPClient({
        "ops": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(Path(__file__).parent.parent / "03-MCP" / "server.py")],
        },
    })

    tools = await client.get_tools()
    # Pass `tools` into a LangChain/LangGraph agent
    print(f"Loaded tools: {[t.name for t in tools]}")
    web_agent = build_web_agent(tools)

if __name__ == "__main__":
    asyncio.run(main())    