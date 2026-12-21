"""The final report for the 02 and 03 agents, as structured output (create_agent's response_format).

A free-text JSON block drifted on Haiku: a MEDIUM label in prose under a HIGH report, actions turned into
objects with a made-up "pending_user_approval" status. A schema fixes the shape and the allowed values.
"""
from typing import Literal

from pydantic import BaseModel, Field


class Action(BaseModel):
    action: str = Field(description="One concrete step, e.g. 'Block 198.51.100.7 at the firewall'")
    status: Literal["done", "to_do"] = Field(
        description="done: a tool already did it in this run (block_ip returned 'Done'); to_do: a person must do it")


class Report(BaseModel):
    verdict: str = Field(description="What happened, with the evidence: log lines, IPs, hosts, times")
    severity: Literal["LOW", "MEDIUM", "HIGH"] = Field(description="Overall severity, per the runbook")
    actions: list[Action] = Field(min_length=1, description="Every recommended or completed action")


if __name__ == "__main__":
    from pydantic import ValidationError

    ok = Report(verdict="db01 compromised", severity="HIGH",
                actions=[{"action": "Block 198.51.100.7 at the firewall", "status": "done"}])
    assert ok.actions[0].status == "done"
    for bad in ({"actions": []}, {"severity": "CRITICAL"}, {"actions": [{"action": "x", "status": "pending"}]}):
        try:
            Report(**{**ok.model_dump(), **bad})
        except ValidationError:
            continue
        raise AssertionError(f"accepted {bad}")
    print("ok")
