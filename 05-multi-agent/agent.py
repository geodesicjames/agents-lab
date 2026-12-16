"""Week 5: a triage agent (ops-mcp tools + ATT&CK retrieval) per alert, plus one log-wide correlation sweep."""
import asyncio
import os
import sys
from pathlib import Path
import re

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain.chat_models import init_chat_model
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools

from attack import load_attack_store
from correlate import build_correlator, other_activity, sweep
from tools import make_attack_tool

load_dotenv(Path(__file__).parent.parent / ".env")
MODEL = os.getenv("MODEL", "claude-sonnet-5-5")

MCP_SERVERS = {
    "ops": {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(Path(__file__).parent.parent / "03-MCP" / "server.py")],
    },
}

SYSTEM = """You are a SOC analyst triaging security alerts.
Investigate with the log and IP tools, then map what the attacker did to MITRE ATT&CK techniques.
Finish with a short report: what happened, the evidence (log lines, IPs), and each ATT&CK technique ID
with a one-line justification and its source link. Do not recommend blocking or other response actions yet.
Scope: map only the activity tied to the alert's own indicators (the IP, account or event it names), plus the steps
that directly led to it or followed from it. A host named in the alert is where to look, not the scope.
If the alert's indicators don't appear in the logs, say so and map nothing.
Report only the alert's own activity: a separate correlation sweep covers the rest of the log.
Mapping rule: a compromised account using sudo to run commands as root counts as T1548.003 (Sudo and Sudo Caching),
even if the log shows no sudoers tampering or caching abuse.
End with one line listing only the technique IDs you mapped, e.g. `TECHNIQUES: T1110.001, T1105` (or `TECHNIQUES: none`)."""

ALERTS = [
    "SIEM alert 2026-11-24 03:06Z: multiple failed SSH logins for user postgres on db01, "
    "followed by a successful login from the same source. Please investigate.",
    "WAF alert 2026-11-24 08:30Z: host web01 received requests for /wp-login.php and /.env "
    "from a single external IP. Please investigate.",
]

TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
TECHNIQUE_URL = re.compile(r"https://attack\.mitre\.org/techniques/T\d{4}(?:/\d{3})?/")


def grounding(messages: list) -> dict[str, set[str]]:
    """Compare what the final report cites against what search_mitre_attack actually returned."""
    retrieved = " ".join(m.text for m in messages if m.type == "tool" and m.name == "search_mitre_attack")
    report = messages[-1].text
    return {
        # a source link the tool never returned: the model presented memory as a lookup
        "unsourced_links": set(TECHNIQUE_URL.findall(report)) - set(TECHNIQUE_URL.findall(retrieved)),
        # any ID never retrieved, including ones only mentioned (e.g. "considered and left out")
        "unretrieved_ids": set(TECHNIQUE_ID.findall(report)) - set(TECHNIQUE_ID.findall(retrieved)),
    }

async def run(agent, alert: str) -> list:
    print(f"\n=== {alert[:70]}…")
    messages = []
    async for update in agent.astream({"messages": [{"role": "user", "content": alert}]}, stream_mode="updates"):
        for node, data in update.items():
            for msg in data.get("messages", []):
                messages.append(msg)
                for call in getattr(msg, "tool_calls", []):
                    print(f"  → {call['name']}({call['args']})")
                if msg.type == "tool":
                    first = msg.text.splitlines()[0] if msg.text else ""
                    print(f"  ← {msg.name}: {first[:90]}")
                elif node == "model" and not getattr(msg, "tool_calls", None):
                    print("\n" + msg.text)
    check = grounding(messages)
    print(f"\n[grounding] unsourced links: {sorted(check['unsourced_links']) or 'none'}")
    print(f"[grounding] IDs never retrieved: {sorted(check['unretrieved_ids']) or 'none'}")
    return messages


def build_agent(tools):
    return create_agent(init_chat_model(MODEL, model_provider="anthropic"), tools, system_prompt=SYSTEM)


async def main():
    attack_tool = make_attack_tool(load_attack_store())  # load once; ~1 s from the saved index
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        tools = [*await load_mcp_tools(session), attack_tool]
        agent = build_agent(tools)
        print("=== correlation sweep (once for all alerts)")
        incidents = await sweep(build_correlator(MODEL, tools))
        for alert in ALERTS:
            messages = await run(agent, alert)
            print("\n" + other_activity(messages[-1].text, incidents))


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        from langchain_core.messages import AIMessage, ToolMessage
        msgs = [
            ToolMessage("T1110.001 Password Guessing\nSource: https://attack.mitre.org/techniques/T1110/001/",
                        name="search_mitre_attack", tool_call_id="1"),
            AIMessage("T1110.001 https://attack.mitre.org/techniques/T1110/001/ and "
                      "T1078 https://attack.mitre.org/techniques/T1078/; left out T1190"),
        ]
        got = grounding(msgs)
        assert got["unsourced_links"] == {"https://attack.mitre.org/techniques/T1078/"}, got
        assert got["unretrieved_ids"] == {"T1078", "T1190"}, got
        print("ok")
    else:
        asyncio.run(main())