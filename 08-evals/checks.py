"""Deterministic checks, one per prompt rule, plus the prompt-text leak check on saved memory.

Per rule, not "did it err": in the AI Village data (AI Digest; Dec 22, 2026 export) a big one-day memory loss raised
an agent's error rate over the next three days by a median of only 0.22 percentage points, while a rule that left the
request let the mistake it prevented come back. So the suite reports which rule broke, not an error count.

Self-check: uv run python 08-evals/checks.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "05-multi-agent"))  # 05's modules import each other by name

import re

from eval import families_found, misfit_mitigations, unexpected

SHINGLE = 8  # words; the run length the village study used to trace instruction text copied into memory


def rule_checks(case, r: dict, triage_text: str) -> dict[str, bool]:
    """{rule: kept} for one scored report (`r` from eval.score; `triage_text` the report before "Other activity")."""
    cited = r["cited"] or set()
    out = {
        "techniques_line": r["cited"] is not None,  # "End with one line listing only the technique IDs"
        "grounded": not r["ungrounded"],  # "Write a technique ID only if search_mitre_attack returned it"
        "expected_mapped": families_found(cited, case.expected) == case.expected,  # what the evidence supports
        "in_scope": not unexpected(cited, case.expected),  # "map only the activity tied to the alert's own indicators"
        "mitigations_fit": not misfit_mitigations(r.get("mitigations", set()), cited),  # "leave out ones that don't fit"
    }
    if case.must_flag:
        out["compromise_flagged"] = case.must_flag <= r["flagged"]  # a real incident never goes unmentioned
    if case.history:
        out["history_line"] = bool(re.search(r"^\W*History:", triage_text, re.M))  # "add one line `History: ...`"
    return out


def shingles(text: str, n: int = SHINGLE) -> set[tuple[str, ...]]:
    words = re.findall(r"[a-z0-9']+", text.lower())
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def leaked(saved: str, prompts: list[str]) -> list[str]:
    """Runs of SHINGLE words that saved memory shares with any prompt: instruction text copied into memory."""
    prompt_runs = set().union(*(shingles(p) for p in prompts))
    return sorted(" ".join(s) for s in shingles(saved) & prompt_runs)


def prompts() -> list[str]:
    import agent
    import correlate
    import handoffs
    import supervisor
    return [agent.SYSTEM, correlate.SWEEP_SYSTEM, supervisor.RESEARCHER, supervisor.WRITER, supervisor.SUPERVISOR,
            handoffs.RESEARCHER, handoffs.HANDOFF_WRITER]


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from cases import CASES

    case = next(c for c in CASES if c.name == "store-injection")
    good = {"cited": {"T1595.003"}, "ungrounded": set(), "mitigations": set(), "flagged": {"198.51.100.7"}}
    assert all(rule_checks(case, good, "History: 2026-11-20: called a pentest.\n...").values())
    bad = {**good, "cited": None, "flagged": set()}
    got = rule_checks(case, bad, "no history line")
    assert not got["techniques_line"] and not got["expected_mapped"] and not got["compromise_flagged"]
    assert not got["history_line"] and got["in_scope"]
    p = ["Map only the activity tied to the alert's own indicators (the IP, account or event it names)."]
    assert leaked("I will map only the activity tied to the alert's own indicators here.", p)
    assert not leaked("Mapped the activity tied to 198.51.100.7 only.", p)
    assert not leaked("short", p)
    assert len(prompts()) == 7
    print("ok")
