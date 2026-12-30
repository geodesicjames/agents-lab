from fastmcp import FastMCP
import json
import os
import re
from pathlib import Path
import dotenv
from collections import Counter

dotenv.load_dotenv()

# OPS_DATA: another data folder with the same files (Week 8 serves a poisoned copy); default is data/ next to this file
DATA = Path(os.getenv("OPS_DATA") or Path(__file__).parent / "data").resolve()

# Instantiate the server application
mcp = FastMCP(
    name="MyServer",
    instructions="This MCP server provides security analysis tools."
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
    if len(hits) > max_lines:  # say so: a silently cut result reads as "that's everything" (Week 6 long-log runs)
        return "\n".join(hits[:max_lines]) + f"\n[showing the first {max_lines} of {len(hits)} matching lines: narrow the pattern]"
    return "\n".join(hits) or "no matches"

@mcp.tool
def read_file(path: str) -> str:
    """Read a file from the data folder. Files: sample.log, ip_intel.json, runbook.md."""
    return _safe(path).read_text()[:8000]

@mcp.tool
def lookup_ip(ip: str) -> str:
    """Look up threat-intel reputation for an IPv4 address."""
    intel = json.loads((DATA / "ip_intel.json").read_text())
    # the ip is echoed so parallel answers can't be mixed up (2026-12-29, after the Week 10 pilot)
    return json.dumps({"ip": ip, **intel.get(ip, {"reputation": "unknown"})})

@mcp.tool
def lookup_failed_attempts_by_ip(file: str = "sample.log") -> str:
    """Count failed login attempts by IP address in a log file."""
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
        summary.append( f"IP {ip} had {count} failed login attempts.")
    return "\n".join(summary) or "no matches"

if __name__ == "__main__":
    mcp.run(transport="stdio")