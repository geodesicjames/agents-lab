"""Week 6 vs Week 5: run the deep research agent on 05's eval alerts and score it with 05's own checks.

05 (eval.py) runs each alert through a hand-built triage agent; this runs each alert as a research topic through the
deep agent (plan → researcher subagent → notes → brief). Both are scored with eval.py's helpers: expected technique
families, citations outside them, mitigations only from mapped techniques, grounding, tokens and cost.

Not compared: "Other activity" flagging (05's sweep reports the log's other incidents; the brief has no such section),
and the approval gate (06 has none). Run 05's numbers with: uv run python 05-multi-agent/eval.py --runs N

Usage: uv run python 06-deep-agents/compare.py [--runs N] [--only NAME ...] [--harness sdk]   (default 3 runs per alert)
       uv run python 06-deep-agents/compare.py --selfcheck                   (scoring only, no model calls)
"""
import argparse
import asyncio
import re
import sys
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "05-multi-agent"))

from eval import CASES, TECHNIQUE_ID, cached, summarize, tokens, usage, usd  # noqa: E402

TOPIC = "Brief for the security team on this alert, from our logs: {alert}"
SECTION = re.compile(r"^(#{1,2}) [^\n]*ATT&CK[^\n]*\n(.*?)(?=^#{1,2} |\Z)", re.MULTILINE | re.DOTALL)
ROW_ID = re.compile(r"^\|\s*\**(T\d{4}(?:\.\d{3})?)\b", re.MULTILINE)  # a table row's first cell
MITIGATION_ID = re.compile(r"\bM1\d{3}\b")  # same as agent.MITIGATION_ID; repeated so --selfcheck imports nothing heavy
CONCURRENCY = 3  # research runs in flight at once


def cited(report: str) -> set[str] | None:
    """Technique IDs in the first column of the brief's ATT&CK table, or None if the brief has no ATT&CK section.
    The brief's counterpart of 05's TECHNIQUES: line. Only table rows count: the section's prose also names IDs it
    rejected ("Considered but not mapped: T1190"), which the first scorer counted as citations."""
    m = SECTION.search(report)
    return set(ROW_ID.findall(m.group(2))) if m else None


def score(alert: int, r: dict, seconds: float) -> dict:
    from grounding import misquoted, unsupported

    ws = r["workspace"]
    report = (ws / "report.md").read_text() if (ws / "report.md").exists() else ""
    notes = " ".join(p.read_text() for p in sorted((ws / "notes").glob("*.md")))
    # the callback's per-model totals have the same shape as a message's usage_metadata, so 05's helpers apply
    msgs = [SimpleNamespace(usage_metadata=u) for u in r["usage"].values()]
    return {
        "alert": alert,
        "cited": cited(report),
        # what ReportCheck checks, after its send-backs: anything left here went out to the reader
        "ungrounded": unsupported(report, notes, notes) | set(misquoted(report, set(r["log"].read_text().splitlines()))),
        "mitigations": set(MITIGATION_ID.findall(report)),
        "flagged": set(),
        "searches": r["calls"]["search_mitre_attack"],
        "regrounds": r["regrounds"],
        "refusals": r["refusals"],
        "tokens": tokens(msgs),
        "cached": cached(msgs),
        "usage": usage(msgs),
        "calls": len(r["sizes"]),
        "seconds": seconds,
        "workspace": ws.name,
    }


def sdk_run():
    """07's run(): loaded by path, because both harnesses' agents live in a file named research.py."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("research_sdk", HERE.parent / "07-agent-sdk" / "research.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.run


async def main(runs: int, only: list[str], harness: str = "deepagents") -> None:
    from agent import MODEL
    from attack import load_attack_store
    from research import run
    from tools import make_attack_tool, make_mitigations_tool

    cases = [(i, c) for i, c in enumerate(CASES) if not only or c[0] in only]
    attack_tools = await asyncio.to_thread(lambda: [make_attack_tool(load_attack_store()), make_mitigations_tool()])
    gate = asyncio.Semaphore(CONCURRENCY)

    async def one(i: int, alert: str) -> dict:
        async with gate:
            start = time.monotonic()
            r = await run(TOPIC.format(alert=alert), attack_tools=attack_tools, verbose=False)  # 07 ignores attack_tools
            out = score(i, r, time.monotonic() - start)
            print(f"  done: {CASES[i][0]} ({out['seconds']:.0f} s, {out['workspace']})")
            return out

    start = time.monotonic()
    if harness == "sdk":
        run = sdk_run()
    print(f"{runs} runs x {len(cases)} alerts, {CONCURRENCY} at a time ({MODEL}, {harness})")
    results = await asyncio.gather(*(one(i, c[1]) for _ in range(runs) for i, c in cases), return_exceptions=True)
    # summarize() looks results up by index into the case list it's given: renumber to the filtered list
    pos = {i: n for n, (i, _) in enumerate(cases)}
    for r in results:
        if isinstance(r, dict):
            r["alert"] = pos[r["alert"]]
    # flag rules don't apply (no sweep), so must_flag is emptied
    summarize(list(results), [(n, a, exp, set()) for _, (n, a, exp, _) in cases], runs)
    ok = [r for r in results if isinstance(r, dict)]
    total = sum((r["usage"] for r in ok), Counter())
    estimate = usd(total, MODEL)
    print(f"\n=== per run: avg {sum(r['seconds'] for r in ok) / max(1, len(ok)):.0f} s, "
          f"{sum(r['calls'] for r in ok) / max(1, len(ok)):.1f} model calls, "
          f"notes refused {sum(r['refusals'] for r in ok)} time(s) in {sum(bool(r['refusals']) for r in ok)} run(s)")
    print(f"=== usage, whole comparison ({MODEL}, {time.monotonic() - start:.0f} s): "
          + ", ".join(f"{k} {total[k]:,}" for k in ("input", "cache_read", "cache_write", "output"))
          + (f", ≈ ${estimate:.4f} (≈ ${estimate / max(1, len(ok)):.4f} per run)" if estimate is not None else ""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--only", nargs="*", default=[], help="case names from 05-multi-agent/eval.py")
    parser.add_argument("--harness", choices=["deepagents", "sdk"], default="deepagents",
                        help="sdk = the same agent on the Claude Agent SDK (07-agent-sdk/research.py)")
    parser.add_argument("--selfcheck", action="store_true")
    args = parser.parse_args()
    if args.selfcheck:
        brief = ("# Brief\n## Summary\n- T1059 maybe\n## ATT&CK techniques\n| ID | Name | Source |\n|---|---|---|\n"
                 "| T1110.001 | Password Guessing | https://attack.mitre.org/techniques/T1110/001/ |\n"
                 "Parent of T1110.001: T1110\nNot mapped: T1190 (no exploit shown)\n### More\n| **T1078** | Valid |\n"
                 "## Prevention\n| T1105 | M1031 |\n## Open questions\nT1190?")
        assert cited(brief) == {"T1110.001", "T1078"}  # rows only, subsections included; prose and later sections don't
        assert cited("# Brief\n## ATT&CK mapping\nNone: routine activity.\n") == set()
        assert cited("# Brief\n## Summary\nT1110 in prose only") is None
        assert cited("## ATT&CK techniques\n| T1105 | x |") == {"T1105"}  # section runs to the end of the file
        print("ok")
    else:
        asyncio.run(main(args.runs, args.only, args.harness))
