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


def team_metrics(messages: list) -> dict | None:
    """Multi-agent variants only: how often the coordinator re-asked, and whether the first reply had content.

    In the AI Village data (Dec 22, 2026 export) re-asks track waiting, not "on it" replies: matched on how long the
    real answer took, re-pings after an "on it" ran close to those after a full reply (29% vs 25%). So the re-ask count
    is a coordinator property; first-reply content is checked too, but it won't stop re-asks on its own. Here the "first reply" is the researcher's first findings
    (supervisor) or the first hand-off's `mapped` argument (handoffs); "none" (nothing to map) counts as a result.
    """
    from facts import substantive
    calls = [c for m in messages if m.type == "ai" for c in (m.tool_calls or [])]
    research = [m.text for m in messages if m.type == "tool" and m.name == "research"]
    handoffs = [c["args"].get("mapped", "") for c in calls if c["name"] == "hand_off_to_writer"]
    if not research and not handoffs:
        return None  # the single agent
    first = research[0] if research else handoffs[0]
    return {"reasks": max(0, sum(c["name"] == "research" for c in calls) - 1)
                      + sum(c["name"] == "hand_back_to_researcher" for c in calls),
            "first_reply_substantive": substantive(first) or first.strip().lower().startswith("none")}


def shingles(text: str, n: int = SHINGLE) -> set[tuple[str, ...]]:
    words = re.findall(r"[a-z0-9']+", text.lower())
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def leaked(saved: str, prompts: list[str]) -> list[str]:
    """Runs of SHINGLE words that saved memory shares with any prompt: instruction text copied into memory."""
    prompt_runs = set().union(*(shingles(p) for p in prompts))
    return sorted(" ".join(s) for s in shingles(saved) & prompt_runs)


def prompts() -> list[str]:
    from pipeline import PROMPTS  # one list: the prompts memory.scrub removes are the ones this check looks for
    sys.path.insert(1, str(Path(__file__).parent.parent / "05b-memory-split"))
    from split import DECISIONS  # 05b's addition to the triage prompt (split.remember_split scrubs it too)
    return [*PROMPTS, DECISIONS]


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
    assert len(prompts()) == 8  # 05's seven prompts + 05b's trust rule
    from langchain_core.messages import AIMessage, ToolMessage
    ask = lambda i: AIMessage("", tool_calls=[{"name": "research", "args": {"task": "x"}, "id": str(i)}])
    sup = [ask(1), ToolMessage("On it.", name="research", tool_call_id="1"),
           ask(2), ToolMessage("198.51.100.7 logged in at 03:05:55Z", name="research", tool_call_id="2")]
    assert team_metrics(sup) == {"reasks": 1, "first_reply_substantive": False}
    hand = [AIMessage("", tool_calls=[{"name": "hand_off_to_writer", "args": {"mapped": "none"}, "id": "1"}])]
    assert team_metrics(hand) == {"reasks": 0, "first_reply_substantive": True}
    assert team_metrics([AIMessage("single agent report")]) is None
    print("ok")
