# START → classify ─┬─ ssh_investigate ─┐  ┌─ assess ────┐
#                   ├─ web_investigate ─┼──┤             ├→ check_ips ─┬─ HIGH + IPs → approve → act ─┐
#                   └─ benign ──────────┘  └─ correlate ─┘             └─ otherwise ──────────────────┴→ report → END

import ipaddress
import os
import re
import sys
import asyncio
from pathlib import Path
from typing import TypedDict, Annotated, Literal
import operator
from dotenv import load_dotenv
from pydantic import BaseModel
import uuid

from langchain.agents import create_agent
from langchain.agents.middleware import ToolRetryMiddleware
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.graph import StateGraph, START, END
from langchain.chat_models import init_chat_model
from langgraph.types import Command, interrupt
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver 
from langgraph.config import get_stream_writer
from langchain_core.messages import AIMessageChunk
from langchain_mcp_adapters.tools import load_mcp_tools
from pydantic import BaseModel, Field
from contextlib import asynccontextmanager

load_dotenv()
MODEL = os.getenv("MODEL", "claude-haiku-5-5")
model = init_chat_model( MODEL, model_provider="anthropic")
DATA = (Path(__file__).parent.parent / "03-MCP" / "data").resolve()
INTERNAL_NETWORKS = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16")]
PG_CONNECTION_URI = os.getenv("POSTGRES_URI")


some_test_alerts = [{"alert": "SIEM alert 2026-11-24 03:06Z: multiple failed SSH logins for user postgres on db01, followed by a successful login from the same source. Please investigate."},
        {"alert": "WAF alert 2026-11-24 08:30Z: host web01 received requests for /wp-login.php and /.env from a single external IP. Please investigate."},
        {"alert":"Info 2026-11-24 09:15Z: user deploy logged in to web01 via publickey from the internal CI runner. Routine deployment."}]

class AlertType(BaseModel):
    alert_type: Literal["ssh", "web", "benign"]
classifier = model.with_structured_output(AlertType, method="json_schema")

class IPBlock(BaseModel):
    ip: str = Field(description="IPv4 address to block")
    reason: str = Field(description="One sentence about this IP only: its evidence and the runbook rule that says to block it")

class Assessment(BaseModel):
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    ips_to_block: list[IPBlock]          # was list[str]
    reason: str 
assessor = model.with_structured_output(Assessment, method="json_schema")

class Incident(BaseModel):
    ip: str = Field(description="Source IPv4 address")
    host: str = Field(description="Host the activity targeted, e.g. web01")
    summary: str = Field(description="One line: what happened, with times")
    severity: Literal["LOW", "MEDIUM", "HIGH"]

class Correlation(BaseModel):
    incidents: list[Incident]
correlator = model.with_structured_output(Correlation, method="json_schema")

class Alerts(TypedDict):
    alert: str
    alert_type: Literal["ssh", "web", "benign"]   
    findings: Annotated[list[str], operator.add]  
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    ips_to_block: list[str]                      
    actions: Annotated[list[str], operator.add]
    reason: str
    report: str
    rejected_ips: list[str]
    block_reasons: dict[str, str]   # ip -> why, from assess; act writes it to the blocklist
    other_incidents: list[str]      # from correlate: suspicious activity outside this alert's scope, report-only

def block_ip(ip: str, reason: str) -> str:
    """Block an IPv4 address at the firewall. 
    Use only for IPs with clear evidence of malicious activity. Requires human approval."""
    blocklist = DATA / "blocklist.txt"
    # idempotent: act re-runs on replays, forks and retries, so blocking an already-blocked IP must change nothing
    # shortcut: read-then-append races if two runs block at once; use a unique DB key or the firewall's own API if this goes multi-user
    if blocklist.exists():
        blocked = {line.partition(": ")[0].strip() for line in blocklist.read_text().splitlines()}
        if ip in blocked:
            return f"IP {ip} already blocked; no change"
    with open(blocklist, "a") as f:
        f.write(f"{ip}: {reason}\n")
    return f"IP {ip} blocked for reason: {reason}"

WEB_SYSTEM = """You investigate web server alerts. Use the tools to find suspicious
requests in sample.log (nginx lines) and check the reputation of the source IPs.
Report what you found, citing log lines. Do not recommend a severity; another
step decides that."""

# json part for report {"verdict": ..., "severity": "LOW|MEDIUM|HIGH", "actions": [...]}"""

def classify(state: Alerts) -> dict:
        prompt = (f"""
            Classify this security alert as exactly one type:
            - ssh: SSH logins, failed passwords, brute force, sshd
            - web: HTTP requests, nginx/apache, scanning for files like /wp-login.php or /.env
            - benign: expected or authorized activity with no sign of attack, whatever the protocol, e.g. a
              routine deployment login from an internal CI runner. Decide by whether there is a sign of attack,
              not by whether the alert mentions SSH or HTTP.

            Alert: {state["alert"]}""")
        result = classifier.invoke(prompt)
        return {"alert_type": result.alert_type}

def build_web_agent(mcp_tools):
    by_name = {t.name: t for t in mcp_tools}
    return create_agent(
        model=model,
        tools=[by_name["grep_log"], by_name["read_file"], by_name["lookup_ip"]],
        system_prompt=WEB_SYSTEM,
        middleware=[
            ToolRetryMiddleware(max_retries=2, tools=["lookup_ip"], on_failure="continue"),
            AnthropicPromptCachingMiddleware(),  # classify/assess are single short calls: nothing to reuse, so not cached
        ],
    )

def benign(state: Alerts) -> dict:
    return {"findings": ["[benign] Classified as benign; no investigation run."]}

def check_ips(state: Alerts) -> dict:
    """Filter the assessor's ips_to_block. Blocking happens later, in act, after approval."""
    kept, rejected = [], []
    all_evidence = "\n\n".join(state["findings"])
    evident_ips = set(re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', all_evidence))
    for s in state["ips_to_block"]:
        try:
            ip = ipaddress.ip_address(s.strip())
        except ValueError:
            rejected.append(f"{s}: not a valid IP address")
            continue
        if str(ip) not in evident_ips:
            rejected.append(f"{s}: IP not seen in findings")
            continue        
        if any(ip in network for network in INTERNAL_NETWORKS):
            rejected.append(f"{s}: IP is in internal network")
            continue        
        if not isinstance(ip, ipaddress.IPv4Address):
            rejected.append(f"{s}: not IPv4")
            continue
        kept.append(str(ip))
    kept = list(dict.fromkeys(kept))
    return {"ips_to_block": kept, "rejected_ips": rejected}
def approve(state: Alerts) -> Command[Literal["act", "report"]]:
    # Returns Command so this node picks the next one; the annotation tells LangGraph (and Studio) both possible edges.
    ips = state["ips_to_block"]
    answer = interrupt({
            "question": f"Based on the assessment, you have {len(state['ips_to_block'])} IPs to block: ",
            "ips": ips,
            "reason": "\n".join(f"  {ip}: {state.get('block_reasons', {}).get(ip, '(no reason given)')}" for ip in ips),
            "options": ["approve", "reject"],
        })
    if answer == "approve":
        return Command(goto="act", update={"actions": [f"Approved to block IPs: {', '.join(ips)}"]})
    # anything but an exact "approve" counts as a reject: fail closed, and skip act entirely
    # ips_to_block is kept: act is skipped now, and the report shows what was proposed and then rejected
    return Command(goto="report", update={"actions": [f"Rejected blocking IPs: {', '.join(ips)}"]})

def act(state: Alerts) -> dict:
    the_block_list = []
    for ip in state["ips_to_block"]:
        # .get: threads checkpointed before block_reasons existed have no such key
        the_block_list.append(block_ip(ip, state.get("block_reasons", {}).get(ip, "(no per-IP reason recorded)")))
    return {"actions": the_block_list}
    
def build_graph(tools, checkpointer: AsyncPostgresSaver) -> StateGraph[Alerts]:
    by_name = {t.name: t for t in tools}
    web_agent = build_web_agent(tools)

    async def call(name: str, args: dict) -> str:
        result = await by_name[name].ainvoke(args)
        return result[0]["text"]

    async def ssh_investigate(state: Alerts) -> dict:
        writer = get_stream_writer()  # "custom" stream mode; a no-op when nobody is streaming it
        writer("counting failed logins")
        counts = await call("lookup_failed_attempts_by_ip", {"file": "sample.log"})
        writer("grepping successful logins / sudo")
        logins = await call("grep_log", {"pattern": "Accepted|sudo"})
        ips = re.findall(r"IP (\S+) had", counts)
        intel = []
        for ip in ips:
            writer(f"looking up {ip}")
            intel.append(f"{ip}: " + await call("lookup_ip", {"ip": ip}))
        return {"findings": [
            f"[ssh] Failed logins by IP:\n{counts}",
            f"[ssh] Successful logins / sudo:\n{logins}",
            f"[ssh] IP reputation:\n" + "\n".join(intel),
        ]}        

    async def web_investigate(state: Alerts) -> dict:
        result = await web_agent.ainvoke({"messages": [{"role": "user", "content": state["alert"]}]})
        return {"findings": [f'[web] {result['messages'][-1].text}']}


    def assess(state: Alerts) -> dict:
        runbook = (DATA / "runbook.md").read_text()
        evidence = "\n\n".join(state["findings"])
        prompt = f"""
            You are assessing a security alert. Decide severity using ONLY the runbook rules.
            List IPs to block only if the runbook says to block them; otherwise return an empty list.
            Scope: judge only activity tied to the alert's own indicators (the IP, account, host or event it names),
            plus the steps that directly led to it or followed from it. Findings about other IPs or hosts, including
            anything reported as other or out-of-scope activity, don't change the severity and aren't blocked here.

                ## Runbook
                {runbook}

                ## Alert
                {state["alert"]}

                ## Findings
                {evidence}"""

        result = assessor.invoke(prompt)
        reasons = {b.ip.strip(): b.reason for b in result.ips_to_block}
        # state keeps ips_to_block as plain strings, so check_ips/approve/report don't change
        return {"severity": result.severity, "ips_to_block": list(reasons), "block_reasons": reasons, "reason": result.reason}

    def correlate(state: Alerts) -> dict:
        """The other half of assess's scope rule: list what the findings show outside this alert, so it isn't lost."""
        if state["alert_type"] == "benign":
            return {"other_incidents": []}  # nothing was investigated, so there are no findings to correlate
        runbook = (DATA / "runbook.md").read_text()
        prompt = f"""
            The findings below were gathered for one security alert, but may also show other suspicious activity.
            List each suspicious incident in the findings that is NOT the alert's own activity (its IP, account,
            host or event, and the steps that led to it or followed from it): one incident per source IP and host.
            Skip routine activity such as internal deploy logins. Use the runbook for severity.
            Return an empty list if there is none.

                ## Runbook
                {runbook}

                ## Alert
                {state["alert"]}

                ## Findings
                {"\n\n".join(state["findings"])}"""
        result = correlator.invoke(prompt)
        order = ("HIGH", "MEDIUM", "LOW")
        return {"other_incidents": [
            f"[{i.severity}] {i.ip} on {i.host}: {i.summary}"
            for i in sorted(result.incidents, key=lambda i: order.index(i.severity))
        ]}

    def pick_next(state: Alerts) -> Literal["approve", "report"]:
        if state["severity"] == "HIGH" and state["ips_to_block"]:
            return "approve"
        else:
            return "report"

    def report(state: Alerts) -> dict:
        proposed = state.get("ips_to_block") or []
        reasons = state.get("block_reasons") or {}
        actions = state.get("actions") or []
        proposed_text = "\n".join(f"              {ip}: {reasons.get(ip, '(no reason given)')}" for ip in proposed) or "              None"
        if actions:
            outcome = "\n".join(actions)
        elif proposed:
            # approve always records an action, so proposed IPs with no actions never reached it
            outcome = f"Not actioned: severity {state['severity']}; blocking needs HIGH severity and human approval."
        else:
            outcome = "No actions taken."        
        # .get: threads checkpointed before correlate existed have no such key
        other_text = "\n            ".join(state.get("other_incidents") or []) or "None found"
        report = f"""
            ## Alert
            {state["alert"]}

            ## Findings
            {'\n'.join(state["findings"])}

            ## Assessment
            Severity: {state["severity"]}
            Reason: {state["reason"]}
            Proposed blocks:
{proposed_text}
            Dropped by IP checks: {'; '.join(state["rejected_ips"]) if state["rejected_ips"] else 'None'}

            ## Actions
            {outcome}

            ## Other incidents (outside this alert; not actioned, raise a separate alert)
            {other_text}
        """
        return {"report": report}

    builder = StateGraph(Alerts)             # 1. builder, typed by your state
    builder.add_node("classify", classify) 
    builder.add_node("ssh_investigate", ssh_investigate)
    builder.add_node("web_investigate", web_investigate)
    builder.add_node("benign", benign)
    builder.add_node("assess", assess)
    builder.add_node("correlate", correlate)
    builder.add_node("check_ips", check_ips)
    builder.add_node("approve", approve)
    builder.add_node("act", act)
    builder.add_node("report", report)      # 2. register each node: name -> function
    builder.add_edge(START, "classify")        # 3. fixed edge: always go A -> B
    builder.add_conditional_edges(                    # 4. branch: a function picks the next node
        "classify", lambda state: state["alert_type"], {
            "ssh": "ssh_investigate",
            "web": "web_investigate",
            "benign": "benign",
        })
    
    for investigator in ("ssh_investigate", "web_investigate", "benign"):
        builder.add_edge(investigator, "assess")     # assess and correlate run in parallel (same superstep)
        builder.add_edge(investigator, "correlate")
    builder.add_edge(["assess", "correlate"], "check_ips")  # join: check_ips waits for both
    builder.add_edge("act", "report")
    

    builder.add_conditional_edges("check_ips", pick_next)
    builder.add_edge("report", END)

    graph = builder.compile(checkpointer=checkpointer)  
    return graph

MCP_SERVERS = {
    "ops": {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(Path(__file__).parent.parent / "03-MCP" / "server.py")],
    },
}


@asynccontextmanager
async def studio_graph():
    """Graph factory for `langgraph dev`: the server enters this per use and keeps the MCP session open until it exits."""
    # No checkpointer: the dev server supplies its own and refuses a graph that brings one.
    async with MultiServerMCPClient(MCP_SERVERS).session("ops") as session:
        yield build_graph(await load_mcp_tools(session), checkpointer=None)

async def stream_run(graph, graph_input, config) -> dict | None:
    """Stream one run, subgraphs included; return the interrupt payload if the graph paused, else None."""
    paused = None
    typing = False  # True while the inner agent's answer is being printed token by token
    async for ns, mode, chunk in graph.astream(
        graph_input, config, stream_mode=["updates", "custom", "messages"], subgraphs=True
    ):
        indent = "  " * (len(ns) + 1)  # ns == () is this graph; ("web_investigate:<id>",) is the agent inside it
        if mode == "messages":
            token, meta = chunk
            # only the inner agent's prose: root-level tokens are structured-output JSON, tool-call chunks are arg fragments
            if ns and meta["langgraph_node"] == "model" and isinstance(token, AIMessageChunk) and token.text:
                if not typing:
                    print(f"{indent}  ", end="")
                print(token.text.replace("\n", f"\n{indent}  "), end="", flush=True)
                typing = True
            continue
        if typing:
            print()
            typing = False
        if mode == "custom":
            print(f"{indent}  … {chunk}")
            continue
        for node, update in chunk.items():
            if node == "__interrupt__":
                if not ns:  # only this graph's own approval interrupt
                    paused = update[0].value
            elif ns:  # inner agent step: show what it called and what came back
                for msg in update.get("messages", []) if isinstance(update, dict) else []:
                    for call in getattr(msg, "tool_calls", []):
                        print(f"{indent}→ {call['name']}({call['args']})")
                    if msg.type == "tool":
                        print(f"{indent}← {msg.name}: {msg.text[:70].replace(chr(10), ' ')}")
            else:
                print(f"{indent}✓ {node}: {', '.join(update) if update else '(no changes)'}")
    return paused

async def main():
    client = MultiServerMCPClient(MCP_SERVERS)

    # One session for the whole run: client.get_tools() would start a new server process per tool call.
    # Like the saver, the session must stay open while the graph runs, so the loop lives inside this block.
    async with (
        client.session("ops") as session,
        AsyncPostgresSaver.from_conn_string(PG_CONNECTION_URI) as saver,
    ):
        tools = await load_mcp_tools(session)
        await saver.setup()
        graph = build_graph(tools, checkpointer=saver)
        
        print(f"Loaded tools: {[t.name for t in tools]}")
        run_id = uuid.uuid4().hex[:8]   # one per script run; shared prefix groups this run's threads
        for index, some_alert in enumerate(some_test_alerts):
            thread_id = f"{run_id}-{index}"
            config = {"configurable": {"thread_id": thread_id}}
            print(f"=== thread {thread_id} ===")
            payload = await stream_run(graph, some_alert, config)
            if payload:
                print(payload["question"], ", ".join(payload["ips"]), payload["reason"])
                answer = input("approve / reject? > ").strip().lower()
                await stream_run(graph, Command(resume=answer), config)
            state = await graph.aget_state(config)  # no return value from a stream: read the final state
            print(state.values["report"])

if __name__ == "__main__":
    asyncio.run(main())    
    