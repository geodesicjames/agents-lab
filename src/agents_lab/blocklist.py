"""The firewall blocklist shared by 04 and 05: 03-MCP/data/blocklist.txt, one "ip: reason" line per block.

Self-check: uv run python src/agents_lab/blocklist.py
"""
from pathlib import Path

BLOCKLIST = (Path(__file__).parent.parent.parent / "03-MCP" / "data" / "blocklist.txt").resolve()


def blocked(path: Path = BLOCKLIST) -> set[str]:
    return {line.partition(": ")[0].strip() for line in path.read_text().splitlines()} if path.exists() else set()


def block_ip(ip: str, reason: str, path: Path = BLOCKLIST) -> str:
    """Block an IPv4 address at the firewall. Callers must have human approval first."""
    # idempotent: graph nodes re-run on replays, forks and retries, so blocking an already-blocked IP must change nothing
    # shortcut: read-then-append races if two runs block at once; use a unique DB key or the firewall's own API if this goes multi-user
    if ip in blocked(path):
        return f"IP {ip} already blocked; no change"
    with open(path, "a") as f:
        f.write(f"{ip}: {reason}\n")
    return f"IP {ip} blocked for reason: {reason}"


if __name__ == "__main__":
    import tempfile

    p = Path(tempfile.mkdtemp()) / "blocklist.txt"
    assert block_ip("203.0.113.45", "brute force", p).startswith("IP 203.0.113.45 blocked")
    assert block_ip("203.0.113.45", "again", p).endswith("no change")
    assert blocked(p) == {"203.0.113.45"} and p.read_text() == "203.0.113.45: brute force\n"
    print("ok")
