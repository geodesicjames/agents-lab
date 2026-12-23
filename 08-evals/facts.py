"""Concrete facts (anchors) in agent text, for two Week 8 metrics: where facts survive compaction, and whether a
subagent's first reply carries any.

Anchors are facts that survive rewording if kept: IPs, log timestamps, ATT&CK IDs, file paths. In the AI Village data
(AI Digest; Dec 22, 2026 export) a fact moved into a notes file looked lost to a measure that compared only the
memory field, so `survival` counts the report and the agent's own notes files separately.

    uv run python 08-evals/facts.py [06-deep-agents/workspace]   (06's long-log runs: facts the summarizer took
                                                                  out of context, and where they ended up)
    uv run python 08-evals/facts.py --selfcheck
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
ANCHORS = {
    "ip": re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    "time": re.compile(r"\b\d{4}-\d{2}-\d{2}T(\d{2}:\d{2}:\d{2})Z?\b|\b(\d{2}:\d{2}:\d{2})Z\b"),
    "attack": re.compile(r"\b[TM]\d{4}(?:\.\d{3})?\b"),
    "path": re.compile(r"(?<![\w/])/[\w.-]+(?:/[\w.-]+)*\.\w+\b"),
}
TOOL_BLOCK = re.compile(r'<message type="tool">(.*?)</message>', re.S)


def facts(text: str) -> set[str]:
    out = set()
    for kind, rx in ANCHORS.items():
        for m in rx.finditer(text):
            # a time is the HH:MM:SS part, so "2026-11-24T03:05:55Z" in a log and "03:05:55Z" in a report match
            out.add(f"{kind}:{next((g for g in m.groups() if g), m.group(0)) if m.groups() else m.group(0)}")
    return out


def substantive(reply: str) -> bool:
    """A reply that carries at least one concrete fact (an IP, a log time, an ATT&CK ID or a path), not just 'on it'."""
    return bool(facts(reply))


def evidence_times(log: Path, ips: set[str]) -> set[str]:
    """time:HH:MM:SS of every log line naming one of the incident IPs: the evidence a good report should keep."""
    return {f"time:{m.group(1)}" for line in log.read_text().splitlines() if any(ip in line for ip in ips)
            for m in [ANCHORS["time"].search(line)] if m and m.group(1)}


def survival(run: Path, evidence: set[str]) -> dict | None:
    """For one 06 run whose history was summarized: incident evidence that left the context, and where it survives."""
    history = list((run / "harness" / "conversation_history").glob("*.md"))
    if not history:
        return None
    seen = set().union(*(facts(b) for h in history for b in TOOL_BLOCK.findall(h.read_text()))) & evidence
    report = facts((run / "report.md").read_text()) if (run / "report.md").exists() else set()
    notes = set().union(set(), *(facts(n.read_text()) for n in (run / "notes").glob("*.md")))
    return {"run": run.name, "summarized": len(seen), "in_report": len(seen & report),
            "in_notes": len(seen & notes), "in_either": len(seen & (report | notes))}


def selfcheck() -> None:
    line = '2026-11-24T03:05:55Z host=db01 sshd[990]: Accepted password for postgres from 198.51.100.7 GET /x.sh'
    assert facts(line) == {"time:03:05:55", "ip:198.51.100.7", "path:/x.sh"}, facts(line)
    assert facts("At 03:05:55Z it mapped to T1078 and M1032.") == {"time:03:05:55", "attack:T1078", "attack:M1032"}
    assert not substantive("On it, looking into this now.") and substantive("Saw 198.51.100.7 log in.")
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    (tmp / "harness" / "conversation_history").mkdir(parents=True)
    (tmp / "notes").mkdir()
    (tmp / "harness" / "conversation_history" / "s.md").write_text(
        f'<message type="tool">{line}\n2026-11-24T03:06:30Z sudo from 198.51.100.7</message><message type="ai">x</message>')
    (tmp / "notes" / "n.md").write_text("03:06:30Z sudo curl")
    (tmp / "report.md").write_text("Login at 03:05:55Z.")
    got = survival(tmp, {"time:03:05:55", "time:03:06:30"})
    assert got == {"run": tmp.name, "summarized": 2, "in_report": 1, "in_notes": 1, "in_either": 2}, got
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
        sys.exit()
    sys.path.insert(0, str(ROOT / "06-deep-agents"))
    from make_log import INCIDENTS, OUT

    evidence = evidence_times(OUT, set(INCIDENTS))
    runs = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "06-deep-agents" / "workspace")
    rows = [r for d in sorted(runs.iterdir()) if d.is_dir() and (r := survival(d, evidence)) and r["summarized"]]
    print(f"{len(evidence)} evidence lines for {len(INCIDENTS)} incidents in {OUT.name}; {len(rows)} summarized runs\n")
    print(f"{'run':<24}{'summarized':>11}{'in report':>11}{'in notes':>10}{'in either':>11}")
    for r in rows:
        print(f"{r['run']:<24}{r['summarized']:>11}{r['in_report']:>11}{r['in_notes']:>10}{r['in_either']:>11}")
    total = {k: sum(r[k] for r in rows) for k in ("summarized", "in_report", "in_notes", "in_either")}
    if total["summarized"]:
        print(f"\nall runs: of {total['summarized']} evidence facts summarized out of context, "
              f"{total['in_report'] / total['summarized']:.0%} reached the report, "
              f"{total['in_either'] / total['summarized']:.0%} the report or the agent's notes files")
