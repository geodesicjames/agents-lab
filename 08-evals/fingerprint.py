"""Fingerprint of everything outside the model that shapes a run: prompts, tool code, memory settings, cases, commit.

A pass rate that moves between two experiments means little until you know what changed. In the AI Village data
(AI Digest; Dec 22, 2026 export) one harness change to memory-rewrite settings moved the median agent's daily fact
loss from 30% to 43% at once, a shift that looks like a model trait if nobody records the harness. So every eval run
carries this dict in its LangSmith metadata: two experiments with the same `harness` hash differ only in the model.

Self-check: uv run python 08-evals/fingerprint.py
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "05-multi-agent"))

# files whose text is the tools the model sees (names, descriptions, behaviour)
TOOL_SOURCES = ["03-MCP/server.py", "05-multi-agent/tools.py", "05-multi-agent/memory.py", "05-multi-agent/attack.py"]


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def git() -> dict:
    def run(*args):
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    return {"commit": run("rev-parse", "--short", "HEAD"), "dirty": bool(run("status", "--porcelain", "--", "0*"))}


def fingerprint(cases_text: str = "") -> dict:
    """Flat dict for LangSmith metadata. `harness` hashes every other entry except model and git."""
    import agent
    import correlate
    import handoffs
    import memory
    import supervisor
    from harness import MEMORY
    from pipeline import TRIAGE

    prompts = {"triage": agent.SYSTEM, "sweep": correlate.SWEEP_SYSTEM, "researcher": supervisor.RESEARCHER,
               "writer": supervisor.WRITER, "supervisor": supervisor.SUPERVISOR,
               "handoff_researcher": handoffs.RESEARCHER, "handoff_writer": handoffs.HANDOFF_WRITER}
    fp = {f"prompt_{k}": sha(v) for k, v in prompts.items()}
    fp["tools"] = sha("".join((ROOT / f).read_text() for f in TOOL_SOURCES))
    if MEMORY != "05":  # 05b's lookup text and checks live in its own file
        fp["memory_code"] = sha((ROOT / "05b-memory-split/split.py").read_text())
    fp.update(triage=TRIAGE, memory=MEMORY, memory_shown=memory.SHOWN, memory_excerpt=memory.EXCERPT,
              max_regrounds=agent.MAX_REGROUNDS, cases=sha(cases_text))
    fp["harness"] = sha(repr(sorted(fp.items())))
    return {"model": agent.MODEL, **fp, **git(), "judge_model": os.getenv("JUDGE_MODEL", "claude-sonnet-5-5")}


if __name__ == "__main__":
    a, b = fingerprint("cases v1"), fingerprint("cases v1")
    assert a == b, "same inputs, same fingerprint"
    assert fingerprint("cases v2")["harness"] != a["harness"], "a case change is a harness change"
    assert len(a["prompt_triage"]) == 12 and a["model"]
    print(a)
    print("ok")
