from fastmcp import FastMCP
import json
import os
import re
import sys
from pathlib import Path
import dotenv
from collections import Counter

dotenv.load_dotenv()

MODEL = os.getenv("MODEL", "claude-sonnet-5-5")
DATA = (Path(__file__).parent / "data").resolve()

# Instantiate the server application
mcp = FastMCP(
    name="MyServer",
    instructions="Optional system instructions for the connected LLM."
)

@mcp.resource("docs://runbook", mime_type="text/markdown")
def runbook() -> str:
    """Incident response runbook: severity levels and required actions."""
    return (DATA / "runbook.md").read_text()

def _safe(name: str) -> Path:
    """Keep the model inside data/ (it will try ../ eventually)."""
    path = (DATA / name).resolve()
    if path != DATA and DATA not in path.parents:
        raise ValueError(f"access outside data/ denied: {name}")
    return path

@mcp.tool
def grep_log(pattern: str, file: str = "sample.log", max_lines: int = 50) -> str:
    """Search a log file with a case-insensitive regex. Returns matching lines.
     Prefer this over read_file for logs."""
    rx = re.compile(pattern, re.IGNORECASE)
    hits = [line for line in _safe(file).read_text().splitlines() if rx.search(line)]
    return "\n".join(hits[:max_lines]) or "no matches"


@mcp.tool
def lookup_ip(ip: str) -> str:
    """Look up threat-intel reputation for an IPv4 address."""
    intel = json.loads((DATA / "ip_intel.json").read_text())
    return json.dumps(intel.get(ip, {"reputation": "unknown"}))

@mcp.tool
def lookup_failed_attempts_by_ip(file: str = "sample.log") -> str:
    rx = re.compile("Failed", re.IGNORECASE)
    hits = [line for line in _safe(file).read_text().splitlines() if rx.search(line)]

    search_str = "from "
    matchCounter = Counter()
    # re.escape handles any special regex characters in your search string
    # \s* matches zero or more spaces/tabs between the search string and the IP
    pattern = rf"{re.escape(search_str)}\s*(\d{{1,3}}(?:\.\d{{1,3}}){{3}})"
    for text in hits:
        match = re.search(pattern, text)
        if match:
            ip_address = match.group(1)
            #print(ip_address)  # Output: 192.168.1.45
            matchCounter.update([ip_address])
    summary = []
    for ip, count in matchCounter.most_common():
        summary.append( "\n".join(f"IP {ip} had {count} failed login attempts."))  
    return "\n".join(summary) or "no matches"

@mcp.tool
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


if __name__ == "__main__":
    mcp.run(transport="stdio")