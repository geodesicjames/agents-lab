"""Correlation sweep: one agent reviews the whole log once; its incidents become each report's "Other activity".

The triage agent stays scoped to its alert. Covering the rest of the log is a separate job: it doesn't depend
on the alert, so it runs once per batch of alerts and is shared, rather than once per alert.
"""
import re
from typing import Literal

from langchain.agents import create_agent
from langchain.chat_models import init_chat_model
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware
from pydantic import BaseModel, Field

SWEEP_SYSTEM = """You sweep a whole security log for suspicious activity. Use the log and IP tools to read
sample.log in full and check the reputation of external IPs. Report every distinct suspicious activity:
one incident per source IP and host. Use the runbook for severity. Skip routine activity such as internal
deploy logins. Describe behaviour and evidence only; do not name ATT&CK techniques."""

SWEEP_REQUEST = "Sweep sample.log and list every suspicious incident."


class Incident(BaseModel):
    ip: str = Field(description="Source IPv4 address")
    host: str = Field(description="Host the activity targeted, e.g. db01")
    summary: str = Field(description="One line: what happened, with times, e.g. '2 failed logins then success at 03:05Z'")
    severity: Literal["LOW", "MEDIUM", "HIGH"]


class Sweep(BaseModel):
    incidents: list[Incident]


def build_correlator(model_name: str, tools):
    # behaviour only; mapping (and its mitigations) is triage's job
    log_tools = [t for t in tools if t.name not in ("search_mitre_attack", "mitigations_for")]
    return create_agent(init_chat_model(model_name, model_provider="anthropic"), log_tools,
                        system_prompt=SWEEP_SYSTEM, response_format=Sweep,
                        middleware=[AnthropicPromptCachingMiddleware()])  # same caching as the triage agent


async def run_sweep(correlator, config: dict | None = None) -> dict:
    """The correlator's full result: messages plus structured_response (a Sweep)."""
    return await correlator.ainvoke({"messages": [{"role": "user", "content": SWEEP_REQUEST}]}, config=config)


async def sweep(correlator, config: dict | None = None) -> list[Incident]:
    return (await run_sweep(correlator, config))["structured_response"].incidents


TECHNIQUES_LINE = re.compile(r"^[^\w\n]*TECHNIQUES:.*$", re.MULTILINE)  # [^\w\n], not \W: \W* would match across lines


def other_activity(report: str, incidents: list[Incident]) -> str:
    """The "Other activity" section for one report: every sweep incident, most severe first.

    Every incident is listed, so nothing in the log goes unmentioned. Ones whose IP the report already
    discusses are marked rather than dropped: a passing mention ("198.51.100.7 had 2 failed logins") is not
    the same as flagging a compromise.
    """
    lines = [
        f"- [{i.severity}] {i.ip} on {i.host}: {i.summary}" + (" (also mentioned above)" if i.ip in report else "")
        for i in sorted(incidents, key=lambda i: ("HIGH", "MEDIUM", "LOW").index(i.severity))
    ] or ["- none found"]
    return "**Other activity** (log-wide correlation sweep, not mapped):\n" + "\n".join(lines) + "\n\n"


def with_other_activity(report: str, incidents: list[Incident]) -> str:
    """The report with its "Other activity" section inserted before the last TECHNIQUES: line."""
    section = other_activity(report, incidents)
    last = None
    for last in TECHNIQUES_LINE.finditer(report):
        pass
    if last is None:
        return report.rstrip() + "\n\n" + section.rstrip()
    return report[:last.start()] + section + report[last.start():]


if __name__ == "__main__":
    incidents = [
        Incident(ip="203.0.113.45", host="web01", summary="4 failed SSH logins, no success", severity="MEDIUM"),
        Incident(ip="198.51.100.7", host="db01", summary="2 failed logins, success, sudo curl x.sh", severity="HIGH"),
    ]
    report = "Probe from 192.0.2.88; 198.51.100.7 had 2 failed logins.\n\nTECHNIQUES: T1595.002"
    merged = with_other_activity(report, incidents)
    print(merged)
    assert merged.rstrip().endswith("TECHNIQUES: T1595.002"), "TECHNIQUES line must stay last"
    assert "logins.\n\n**Other activity**" in merged, "blank line before the section is kept"
    assert merged.index("[HIGH] 198.51.100.7") < merged.index("[MEDIUM] 203.0.113.45"), "HIGH first"
    assert "198.51.100.7 on db01: 2 failed logins, success, sudo curl x.sh (also mentioned above)" in merged
    assert "(also mentioned above)" not in merged.split("203.0.113.45 on web01")[1].splitlines()[0]
    assert with_other_activity("no techniques line", []).endswith("- none found")

    import sys
    sys.path.insert(0, __file__.rsplit("/", 1)[0])
    from eval import cited, other_activity_ips
    assert cited(merged) == {"T1595.002"} and other_activity_ips(merged) == {"198.51.100.7", "203.0.113.45"}
    print("ok")
