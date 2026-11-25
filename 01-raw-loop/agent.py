"""Week 1: a tool-using agent with no framework.

The whole "agent" is the loop in run(): call the model, run any tools it asks for,
send the results back, repeat until it answers or hits MAX_STEPS.

Run from the repo root:
    uv run python 01-raw-loop/agent.py "Did anyone get into our servers last night?"
"""
import json
import os
import re
import sys
from pathlib import Path

import anthropic
from dotenv import load_dotenv
from langsmith import traceable
from langsmith.wrappers import wrap_anthropic

load_dotenv()

MODEL = os.getenv("MODEL", "claude-sonnet-5-5")
DATA = (Path(__file__).parent / "data").resolve()
MAX_STEPS = 10

# wrap_anthropic sends every model call to LangSmith as a trace span.
client = wrap_anthropic(anthropic.Anthropic())

SYSTEM = """You are a security analyst assistant. Investigate using the tools.
Base every claim on tool output; cite log lines. If evidence is missing, say so.
Finish with: verdict, severity (LOW/MEDIUM/HIGH), and recommended actions per the runbook."""


# ---------- Tools: plain Python functions ----------

def _safe(name: str) -> Path:
    """Keep the model inside data/ (it will try ../ eventually)."""
    path = (DATA / name).resolve()
    if path != DATA and DATA not in path.parents:
        raise ValueError(f"access outside data/ denied: {name}")
    return path


@traceable(run_type="tool")
def read_file(path: str) -> str:
    return _safe(path).read_text()[:8000]


@traceable(run_type="tool")
def grep_log(pattern: str, file: str = "sample.log", max_lines: int = 50) -> str:
    rx = re.compile(pattern, re.IGNORECASE)
    hits = [line for line in _safe(file).read_text().splitlines() if rx.search(line)]
    return "\n".join(hits[:max_lines]) or "no matches"


@traceable(run_type="tool")
def lookup_ip(ip: str) -> str:
    intel = json.loads((DATA / "ip_intel.json").read_text())
    return json.dumps(intel.get(ip, {"reputation": "unknown"}))


TOOL_FUNCS = {"read_file": read_file, "grep_log": grep_log, "lookup_ip": lookup_ip}

# ---------- Tool schemas: what the model sees. The descriptions ARE the prompt. ----------

TOOLS = [
    {
        "name": "read_file",
        "description": "Read a file from the data folder. Files: sample.log, ip_intel.json, runbook.md.",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "File name, e.g. runbook.md"}},
            "required": ["path"],
        },
    },
    {
        "name": "grep_log",
        "description": "Search a log file with a case-insensitive regex. Returns matching lines. "
                       "Prefer this over read_file for logs.",
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Python regex, e.g. 'Accepted|Failed'"},
                "file": {"type": "string", "default": "sample.log"},
                "max_lines": {"type": "integer", "default": 50},
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "lookup_ip",
        "description": "Look up threat-intel reputation for an IPv4 address.",
        "input_schema": {
            "type": "object",
            "properties": {"ip": {"type": "string"}},
            "required": ["ip"],
        },
    },
]


# ---------- The agent loop ----------

@traceable(name="raw_agent")
def run(question: str) -> str:
    messages = [{"role": "user", "content": question}]
    total_in = total_out = 0

    for step in range(1, MAX_STEPS + 1):
        resp = client.messages.create(
            model=MODEL, max_tokens=2048, system=SYSTEM, tools=TOOLS, messages=messages
        )
        total_in += resp.usage.input_tokens
        total_out += resp.usage.output_tokens
        messages.append({"role": "assistant", "content": resp.content})

        if resp.stop_reason != "tool_use":
            print(f"[{step} steps, {total_in} in / {total_out} out tokens]", file=sys.stderr)
            return "".join(b.text for b in resp.content if b.type == "text")

        results = []
        for block in resp.content:
            if block.type != "tool_use":
                continue
            print(f"  step {step}: {block.name}({json.dumps(block.input)})", file=sys.stderr)
            try:
                output, is_error = TOOL_FUNCS[block.name](**block.input), False
            except Exception as e:  # errors go back to the model so it can recover
                output, is_error = f"Error: {e}", True
            results.append({
                "type": "tool_result", "tool_use_id": block.id,
                "content": output, "is_error": is_error,
            })
        messages.append({"role": "user", "content": results})

    return f"Stopped after {MAX_STEPS} steps without a final answer."


if __name__ == "__main__":
    q = " ".join(sys.argv[1:]) or "Review last night's logs. Did anyone get in? What should we do?"
    print(run(q))
