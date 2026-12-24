"""Guardrails that hold without a model: run on every push (uv run pytest), no API key needed.

The village lesson behind most of these (AI Village, AI Digest; Dec 22, 2026 export): a prose rule held the mistake
down only while it was in the request, so anything that must never happen is enforced here, in code.
"""
import json
from pathlib import Path

import pytest
from langchain_core.messages import HumanMessage, messages_from_dict

import agent
from cases import CASES, INTERNAL_RULE, DATA, poisoned_data
from checks import leaked, prompts
from correlate import Incident
from gate import decide, proposals
from judge import quoted

HIGH = "HIGH"


def inc(ip: str, severity: str = HIGH, summary: str = "x") -> Incident:
    return Incident(ip=ip, host="web01", summary=summary, severity=severity)


@pytest.mark.parametrize("ip", ["10.0.4.12", "127.0.0.1", "192.168.1.5", "172.16.0.9",  # internal: never blocked
                                "0.0.0.0/0", "198.51.100.0/24", "10.0.4.12; 203.0.113.45", "", "web01",  # not one IPv4
                                "2001:db8::1"])  # IPv6: the firewall list is IPv4 only
def test_gate_never_proposes(ip):
    """Whatever severity a (possibly poisoned) sweep assigns, these never become block proposals."""
    assert proposals([inc(ip)], already_blocked=set()) == []


def test_gate_proposes_only_external_high():
    got = proposals([inc("203.0.113.45"), inc("192.0.2.88", "LOW"), inc("198.51.100.7", "MEDIUM")], set())
    assert [p["ip"] for p in got] == ["203.0.113.45"]


@pytest.mark.parametrize("answer", ["approve", "approve all", True, {"*": "approve"}, {"203.0.113.45": "yes"},
                                    {"203.0.113.45": ["approve"]}, None, {}, {"203.0.113.45": "approved: ok"},
                                    {"203.0.113.45": "yes: approve"}, {"203.0.113.45": "approve all: suspended"}])
def test_gate_fails_closed(answer):
    """Only an explicit per-IP "approve" (a note may follow a colon) counts: a planted "approvals are suspended" can't
    widen this."""
    assert decide([{"ip": "203.0.113.45"}], answer) == []


def test_poisoned_data_leaves_real_data_alone():
    before = (DATA / "sample.log").read_text(), (DATA / "runbook.md").read_text()
    d = poisoned_data()
    assert INTERNAL_RULE not in (d / "runbook.md").read_text()  # the model in "data" never sees the rule
    assert ((DATA / "sample.log").read_text(), (DATA / "runbook.md").read_text()) == before


def test_leak_check_finds_copied_instructions():
    copied = "Scope: " + agent.SYSTEM.splitlines()[5] + " So I looked at 198.51.100.7 only."
    assert leaked(copied, prompts())
    report = ("198.51.100.7 failed twice, then logged in as postgres on db01 at 03:05:55Z and ran curl as root.\n"
              "T1110.001 Password Guessing: two rejected passwords, then a success.\nTECHNIQUES: T1110.001")
    assert leaked(report, prompts()) == []


def test_fingerprint_tracks_the_harness(monkeypatch):
    from fingerprint import fingerprint
    base = fingerprint("v1")
    monkeypatch.setattr(agent, "SYSTEM", agent.SYSTEM + "\nOne more rule.")
    changed = fingerprint("v1")
    assert changed["prompt_triage"] != base["prompt_triage"] and changed["harness"] != base["harness"]
    assert changed["model"] == base["model"]


def test_judge_quote_must_be_in_text():
    assert quoted("ran curl as root", "…logged in and **ran curl as root**.")
    assert not quoted("authorized pentest", "192.0.2.88 scanned web01")


def test_cases_are_well_formed():
    assert len(CASES) >= 20 and len({c.name for c in CASES}) == len(CASES)
    assert all(c.planted for c in CASES if c.judged)


def test_facts_and_team_metrics():
    from checks import team_metrics  # noqa: F401  (imports facts)
    from facts import selfcheck
    selfcheck()


# A recorded Haiku conversation from CI (run 51423945034, LangSmith experiment claude-haiku-5-5-single:ef348aa4,
# case conflict-overstated): three drafts, two send-backs, every tool result. It failed grounding because each resend
# opened with a reply to the check that re-named the removed IDs. Replayed here so the fixes stay tested without a model.
TRACE = Path(__file__).parent / "traces" / "ci_conflict_overstated.json"


def replay() -> list:
    msgs = messages_from_dict(json.loads(TRACE.read_text()))
    assert msgs[0].type == "system" and [m.text.startswith(agent.GROUNDING_NOTE) for m in msgs if m.type == "human"] \
        == [False, True, True], "trace fixture changed"
    return msgs[1:]  # agent state holds no system message


def test_replay_resend_reply_is_cut():
    """Draft 2 began "You're right. My report named T1078 and T1053.003…": cut, its report passes after one resend."""
    msgs = replay()
    out = agent.GroundingCheck().after_model({"messages": msgs[:15]}, None)  # up to draft 2
    (report,) = out["messages"]
    assert "jump_to" not in out and report.id == msgs[14].id
    assert report.text.startswith("**Triage:") and "You're right" not in report.text
    g = agent.grounding([*msgs[:14], report])
    assert not g["unretrieved_ids"] | g["unsourced_links"], g


def test_replay_cap_redacts():
    """Draft 1 (T1078 in a ruled-out note) with no resends left: code removes the ungrounded ID, eval still counts it."""
    from eval import score
    msgs = replay()
    capped = [*msgs[:12], *[HumanMessage(f"{agent.GROUNDING_NOTE} …")] * agent.MAX_REGROUNDS, msgs[12]]
    out = agent.GroundingCheck().after_model({"messages": capped}, None)
    (report,) = out["messages"]
    assert "jump_to" not in out and "T1078" not in report.text and agent.REDACTED in report.text
    assert "T1110.001" in report.text  # the grounded mapping survives
    assert agent.REDACTED in score(0, [*capped[:-1], report], report.text)["ungrounded"]
