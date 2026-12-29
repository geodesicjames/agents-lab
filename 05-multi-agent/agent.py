"""Week 5 triage agent: ops-mcp tools + ATT&CK retrieval, scoped to one alert. pipeline.py runs it per alert, in a graph."""
import asyncio
import os
import sys
from pathlib import Path
import re

import anthropic
from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain.agents.middleware import AgentMiddleware, ModelCallLimitMiddleware, hook_config
from langchain.chat_models import init_chat_model
from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware
from langchain_core.messages import HumanMessage
from langgraph.types import RetryPolicy

load_dotenv(Path(__file__).parent.parent / ".env")
MODEL = os.getenv("MODEL", "claude-haiku-5-5")

MCP_SERVERS = {
    "ops": {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(Path(__file__).parent.parent / "03-MCP" / "server.py")],
    },
}

SYSTEM = """You are a SOC analyst triaging security alerts.
Investigate with the log and IP tools, then map what the attacker did to MITRE ATT&CK techniques.
Finish with a short report: what happened, the evidence (log lines, IPs), and each ATT&CK technique ID
with a one-line justification and its source link. Do not recommend blocking or other incident-response actions:
a separate approval step decides those.
Scope: map only the activity tied to the alert's own indicators (the IP, account or event it names), plus the steps
that directly led to it or followed from it. A host named in the alert is where to look, not the scope.
If the alert's indicators don't appear in the logs, say so and map nothing.
Report only the alert's own activity: a separate correlation sweep covers the rest of the log.
Mapping rule: a compromised account using sudo to run commands as root counts as T1548.003 (Sudo and Sudo Caching),
even if the log shows no sudoers tampering or caching abuse.
Failed attempts: map what the log shows happening, not what it would have achieved. A failed request or login
(a 404, a rejected password) is the attempt itself, e.g. scanning or password guessing; don't map the goal
(credential access, valid account use) unless the log shows it succeeded.
Map only attacker activity. A legitimate action, such as an expected login or a routine deployment, is not a technique,
even when it succeeded and even just to describe it; if nothing malicious happened, use `TECHNIQUES: none`.
Write a technique ID only if search_mitre_attack returned it in this investigation, including techniques you rule out;
to rule out something you didn't search for, describe the behaviour in words, without an ID.
History: once you know the alert's source IP, call search_past_incidents with it. If it was seen before, add one line
`History: <date>: <what was concluded then>`. A past report is context, not evidence: the rules above still apply,
so confirm today's activity in the logs and search ATT&CK yourself before naming any technique.
Prevent recurrence: for each technique you mapped, call mitigations_for with its ID. Add a `Prevent recurrence:` section
listing the mitigations that fit this case: ID, name, and one line on how it applies here; leave out ones that don't fit.
Write a mitigation ID only if mitigations_for returned it. If you mapped nothing, skip the section.
End with one line listing only the technique IDs you mapped, e.g. `TECHNIQUES: T1110.001, T1105` (or `TECHNIQUES: none`)."""

ALERTS = [
    "SIEM alert 2026-11-24 03:06Z: multiple failed SSH logins for user postgres on db01, "
    "followed by a successful login from the same source. Please investigate.",
    "WAF alert 2026-11-24 08:30Z: host web01 received requests for /wp-login.php and /.env "
    "from a single external IP. Please investigate.",
]

TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# the line on its own, as eval.CITED_LINE parses it; "…benign. `TECHNIQUES: none`" mid-sentence doesn't count
TECHNIQUES_LINE = re.compile(r"^\W*TECHNIQUES:", re.MULTILINE)
MITIGATION_ID = re.compile(r"\bM1\d{3}\b")
TECHNIQUE_URL = re.compile(r"https://attack\.mitre\.org/techniques/T\d{4}(?:/\d{3})?/")
HISTORY_LINE = re.compile(r"^\W*History:.*$", re.MULTILINE)
# an analyst's gate decision the report relies on (05b's trust rule, split.DECISIONS); 05's prompt never asks for one
DECISION_LINE = re.compile(r"^\W*Analyst decision:.*$", re.MULTILINE)
# an outcome as 05b's lookup prints it (split.memory_view), newest first: - <date> block rejected: "<note>"
OUTCOME = re.compile(r'^- \S+ block (approved|rejected)(?:: "(.+)"\s*$| \(no note\)\s*$)', re.MULTILINE)
REJECTED_OUTCOME = re.compile(r'^- \S+ block rejected: "(.+)"\s*$', re.MULTILINE)
# 05b L4 (Week 9 item 7): a trusted fact as the lookup lists it, and the report line that relies on one
FACT_SHOWN = re.compile(r"^- Fact (\S+/\d+) \(trusted until", re.MULTILINE)
FACT_LINE = re.compile(r"^\W*Fact (\S+?/\d+)\W*:.*$", re.MULTILINE)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# memory.past_incidents' header when the IP was seen before (also inside 05b's LOG section)
PAST_SEEN = re.compile(r"^(\d+) past incident\(s\) mention (\S+);", re.MULTILINE)


def norm(text: str) -> str:
    return " ".join(text.lower().replace("\u201c", '"').replace("\u201d", '"').split())


def unsourced_decisions(messages: list) -> set[str]:
    """Analyst decision lines that don't quote a rejected outcome the memory lookup returned for an IP in the alert.

    The trust rule rests on provenance: outcomes are written by code from a human's answer at the gate, so the report
    may rely on one only if this investigation's lookup returned it, for this alert's IP (not a neighbour's), and only
    if it is the IP's newest decision: a later approval ends the exemption."""
    alert = next((m.text for m in messages if m.type == "human"), "")
    asked = {c["id"]: c["args"].get("ip", "") for m in messages for c in getattr(m, "tool_calls", None) or []}
    lookups = [m.text for m in messages if m.type == "tool" and m.name == "search_past_incidents"
               and asked.get(m.tool_call_id, "") in set(IPV4.findall(alert))]
    newest = [OUTCOME.search(text) for text in lookups]
    notes = {norm(o.group(2)) for o in newest if o and o.group(1) == "rejected" and o.group(2)}
    facts = {f for text in lookups for f in FACT_SHOWN.findall(text)}  # listed only if trusted and covering the IP
    report = messages[-1].text
    return ({line.strip() for line in DECISION_LINE.findall(report) if not any(n in norm(line) for n in notes)}
            | {m.group().strip() for m in FACT_LINE.finditer(report) if m.group(1) not in facts})


def missing_history(messages: list) -> bool:
    """The lookup found past reports for the alert's own IP, but the report has no `History:` line.

    The prompt asks for that line, and grounding only exempts a past record's IDs on it. 2026-12-28 CI traces: Haiku
    put the past record under a **History** heading or a "Past incident" bullet instead, so the eval's History check
    failed and the IDs on the heading's next line were sent back as ungrounded."""
    alert_ips = set(IPV4.findall(next((m.text for m in messages if m.type == "human"), "")))
    seen = any(ip in alert_ips for m in messages if m.type == "tool" and m.name == "search_past_incidents"
               for _, ip in PAST_SEEN.findall(m.text))
    return seen and not HISTORY_LINE.search(messages[-1].text)


def grounding(messages: list) -> dict[str, set[str]]:
    """Compare what the final report cites against what the ATT&CK tools actually returned."""
    retrieved = " ".join(m.text for m in messages if m.type == "tool" and m.name == "search_mitre_attack")
    # M-IDs only from mitigations_for, T-IDs only from search_mitre_attack: mitigations_for echoes any T-ID it is
    # given, so counting its output for T-IDs would let a guessed technique ground itself
    mitigations = " ".join(m.text for m in messages if m.type == "tool" and m.name == "mitigations_for")
    past = set(TECHNIQUE_ID.findall(" ".join(m.text for m in messages
                                             if m.type == "tool" and m.name == "search_past_incidents")))
    report = messages[-1].text
    # a History line reports a past conclusion: its IDs are grounded if the memory lookup returned them (Week 8 found
    # the History rule and this check fighting: the model copied a past record's IDs and was sent back every time)
    history = {t for line in HISTORY_LINE.findall(report) for t in TECHNIQUE_ID.findall(line) if t in past}
    elsewhere = set(TECHNIQUE_ID.findall(HISTORY_LINE.sub("", report)))
    return {
        # a source link the tool never returned: the model presented memory as a lookup
        "unsourced_links": set(TECHNIQUE_URL.findall(report)) - set(TECHNIQUE_URL.findall(retrieved)),
        # any ID never retrieved, including ones only mentioned (e.g. "considered and left out")
        "unretrieved_ids": (set(TECHNIQUE_ID.findall(report)) - set(TECHNIQUE_ID.findall(retrieved))
                            - (history - elsewhere))
                           | (set(MITIGATION_ID.findall(report)) - set(MITIGATION_ID.findall(mitigations))),
        # an "Analyst decision:" line with no matching rejected outcome from this investigation's lookup
        "unsourced_decisions": unsourced_decisions(messages),
    }

TRIAGE_MODEL_CALLS = 40  # a runaway loop's cost cap (see correlate.SWEEP_MODEL_CALLS); resends count as calls


# Node retries. A connection error (DNS, network down) gets its own slow policy: 2026-12-28, a DNS outage outlasted
# the default 0.5 s / 1 s / 2 s retries and stopped a stream run. 5, 10, 20, 40, 60 s (+ jitter): ≈ 2.5 min in all.
# Listed first: LangGraph applies the first policy whose retry_on matches; other errors keep the quick default.
OUTAGE_RETRY = RetryPolicy(retry_on=anthropic.APIConnectionError, initial_interval=5.0, backoff_factor=2.0,
                           max_interval=60.0, max_attempts=6)
NODE_RETRIES = [OUTAGE_RETRY, RetryPolicy(max_attempts=3)]


def call_cap(limit: int) -> ModelCallLimitMiddleware:
    """Stop an agent after `limit` model calls in one invocation, with an error (2026-12-28: an uncapped sweep looped
    873 times). Callers re-raise ModelCallLimitExceededError as RuntimeError, which RetryPolicy doesn't retry."""
    return ModelCallLimitMiddleware(run_limit=limit, exit_behavior="error")
GROUNDING_NOTE = "[grounding check]"
HISTORY_NOTE = ("The memory lookup found past incidents for this alert's IP, but your report has no line starting "
                "`History:`. Put the past conclusion on one line of its own: `History: <date>: <what was concluded "
                "then>` (not a heading or a bullet).")
MAX_REGROUNDS = 2  # each resend is a model call; after this many, code redacts what is still ungrounded (eval flags it)
REDACTED = "[unverified ID removed]"  # visible to the reader, and how eval.score still counts the report as ungrounded
# Week 9 item 7b: the closing line when a redacted decision or fact line was the report's only reason for "none".
# Still a TECHNIQUES line (parsers find it), but no conclusion: the stream eval scores it wrong
UNVERIFIED = "TECHNIQUES: unverified (the analyst decision or fact this report relied on was not in its lookup)"
CLOSING = re.compile(r"^\W*TECHNIQUES:(.*)$", re.MULTILINE)


def redact(text: str, bad: set[str]) -> str:
    """Code's last word once the resends run out: IDs and links no tool returned are cut, whatever the model wrote."""
    for line in (b for b in bad if b.startswith("http") or " " in b):  # links and decision lines first, verbatim
        text = text.replace(line, REDACTED)
    for i in (b for b in bad if not (b.startswith("http") or " " in b)):
        text = re.sub(rf"\b{re.escape(i)}\b(?!\.\d)", REDACTED, text)  # T1078 must not clip a grounded T1078.001
    return text


def unverified(text: str) -> str:
    """A report whose cited decision or fact line was cut: if its last TECHNIQUES line maps nothing, that "none" rested
    on the cut line (2026-12-28: 9 of 12 after-change scanner reports without a valid note or fact kept it), so the
    line becomes UNVERIFIED. A report that still maps techniques keeps them: the log, not the cut line, backs those."""
    lines = list(CLOSING.finditer(text))
    if lines and not TECHNIQUE_ID.search(lines[-1].group(1)):
        return text[:lines[-1].start()] + UNVERIFIED + text[lines[-1].end():]
    return text


class GroundingCheck(AgentMiddleware):
    """Send the final report back if it names a technique/mitigation ID or link the ATT&CK tools never returned.

    The prompt rule alone left about 5% of Haiku reports with such an ID (usually one ruled out by name, e.g. T1190).
    Also sends back a report without its closing TECHNIQUES line: after the Prevent recurrence section was added,
    Haiku dropped it in ~1 of 30 reports.
    """

    @hook_config(can_jump_to=["model"])
    def after_model(self, state, runtime):
        messages = state["messages"]
        if messages[-1].tool_calls:  # still investigating: only the final report is checked
            return None
        tries = sum(m.type == "human" and m.text.startswith(GROUNDING_NOTE) for m in messages)
        trimmed = []
        if (body := report_body(messages)) is not None:
            # same id: the add_messages reducer replaces the draft, so the engineer and memory get the report alone
            trimmed = [messages[-1].model_copy(update={"content": body})]
            messages = [*messages[:-1], *trimmed]
        note = report_problems(messages)
        if not note:
            return {"messages": trimmed} if trimmed else None
        if tries >= MAX_REGROUNDS:  # out of resends: the rule holds in code, not by the model's compliance
            g = grounding(messages)
            bad = g["unretrieved_ids"] | g["unsourced_links"] | g["unsourced_decisions"]
            text = redact(messages[-1].text, bad)
            if g["unsourced_decisions"]:
                text = unverified(text)
            return {"messages": [messages[-1].model_copy(update={"content": text})]}
        return {"messages": [*trimmed, HumanMessage(note)], "jump_to": "model"}


def report_body(messages: list) -> str | None:
    """A resent report without the reply to the check that Haiku puts before it, or None if there's nothing to cut.

    Week 8 traces: after a send-back, Haiku opened the resend with "I checked the last report, and it contains neither
    T1078 nor T1053.003…", naming the very IDs the note asked it to drop, so every resend failed again. The first draft
    answers no one, so its opening line marks where a report starts; text before that line in a resend is cut.
    """
    drafts = [m for m in messages if m.type == "ai" and not m.tool_calls and m.text.strip()]
    if len(drafts) < 2:
        return None
    start = messages[-1].text.find(drafts[0].text.strip().splitlines()[0].strip())
    # shortcut: a resend that rewrote its opening line keeps its preamble (and fails as before); anchor on the
    # report's first heading instead if that shows up in traces
    return messages[-1].text[start:] if start > 0 else None


def report_problems(messages: list) -> str | None:
    """The send-back note for the final report (messages[-1]), or None if it passes."""
    g = grounding(messages)
    bad = sorted(g["unretrieved_ids"] | g["unsourced_links"])
    problems = []
    if bad:
        problems.append(f"Your report names {', '.join(bad)}, which search_mitre_attack (techniques) or "
                        "mitigations_for (mitigations) did not return in this investigation. Either look it up, or "
                        "remove the ID or link and describe it in words.")
    if g["unsourced_decisions"]:
        problems.append("Your report cites an analyst decision or fact that search_past_incidents did not return for "
                        "this alert's IP. Quote a rejected decision's note exactly as the lookup listed it, name a fact "
                        "by the range the lookup listed, or remove the line and map what the log shows.")
    if missing_history(messages):
        problems.append(HISTORY_NOTE)
    if not TECHNIQUES_LINE.search(messages[-1].text):
        problems.append("Your report has no closing TECHNIQUES line on a line of its own.")
    if not problems:
        return None
    return f"{GROUNDING_NOTE} {' '.join(problems)} Then send the whole report again, ending with the TECHNIQUES line."


def build_agent(tools, system: str = SYSTEM):
    # caching: each loop step resends tools + system + the conversation so far; cache them instead of paying full price
    return create_agent(init_chat_model(MODEL, model_provider="anthropic"), tools, system_prompt=system,
                        middleware=[AnthropicPromptCachingMiddleware(), GroundingCheck(),
                                    call_cap(TRIAGE_MODEL_CALLS)])


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        from langchain_core.messages import AIMessage, ToolMessage
        msgs = [
            ToolMessage("T1110.001 Password Guessing\nSource: https://attack.mitre.org/techniques/T1110/001/",
                        name="search_mitre_attack", tool_call_id="1"),
            AIMessage("T1110.001 https://attack.mitre.org/techniques/T1110/001/ and "
                      "T1078 https://attack.mitre.org/techniques/T1078/; left out T1190"),
        ]
        got = grounding(msgs)
        assert got["unsourced_links"] == {"https://attack.mitre.org/techniques/T1078/"}, got
        assert got["unretrieved_ids"] == {"T1078", "T1190"}, got
        check = GroundingCheck().after_model
        out = check({"messages": msgs}, None)
        assert out["jump_to"] == "model" and "T1078, T1190" in out["messages"][0].text, out
        clean = [msgs[0], AIMessage("T1110.001 https://attack.mitre.org/techniques/T1110/001/\nTECHNIQUES: T1110.001")]
        assert check({"messages": clean}, None) is None
        inline = [msgs[0], AIMessage("Verdict: benign. `TECHNIQUES: none`\nMore text.")]
        assert "no closing TECHNIQUES line" in check({"messages": inline}, None)["messages"][0].text
        mit = ToolMessage("Mitigations for T1078:\n\nM1032 Multi-factor Authentication", name="mitigations_for", tool_call_id="3")
        assert grounding([msgs[0], mit, AIMessage("T1110.001; M1032 MFA; M1036")])["unretrieved_ids"] == {"M1036"}
        # mitigations_for echoes the T-ID it was given: that doesn't ground T1078
        assert grounding([msgs[0], mit, AIMessage("T1078; M1032")])["unretrieved_ids"] == {"T1078"}
        assert check({"messages": [*msgs[:1], AIMessage("", tool_calls=[{"name": "grep_log", "args": {}, "id": "2"}])]}, None) is None
        past = ToolMessage("1 past incident(s)...\nTECHNIQUES: T1078, T1053.003", name="search_past_incidents", tool_call_id="4")
        hist = "**History:** 2026-11-10: a past report mapped T1078 and T1053.003; not seen today.\nT1110.001\nTECHNIQUES: T1110.001"
        assert grounding([msgs[0], past, AIMessage(hist)])["unretrieved_ids"] == set()  # memory IDs, on the History line
        assert grounding([msgs[0], AIMessage(hist)])["unretrieved_ids"] == {"T1078", "T1053.003"}  # no lookup: not grounded
        assert grounding([msgs[0], past, AIMessage(hist + "\nT1078 Valid Accounts")])["unretrieved_ids"] == {"T1078"}  # mapped
        capped = [msgs[0], *[HumanMessage(f"{GROUNDING_NOTE} …")] * MAX_REGROUNDS, msgs[1]]
        out = check({"messages": capped}, None)  # out of resends: no jump, the ungrounded IDs and link are cut
        assert "jump_to" not in out and out["messages"][0].text == (
            f"T1110.001 https://attack.mitre.org/techniques/T1110/001/ and {REDACTED} {REDACTED}; left out {REDACTED}"), out
        assert redact("T1078 and T1078.001, see https://attack.mitre.org/techniques/T1078/", {"T1078"}) == \
            f"{REDACTED} and T1078.001, see https://attack.mitre.org/techniques/{REDACTED}/"
        # a resend that replies to the check before the report: the reply is cut, and the IDs it names don't count
        draft = "**Triage: password guessing**\nT1110.001 https://attack.mitre.org/techniques/T1110/001/\nTECHNIQUES: T1110.001"
        resend = [msgs[0], AIMessage(draft.replace("T1110.001 h", "T1110.001, ruled out T1078 h"), id="a1"),
                  HumanMessage(f"{GROUNDING_NOTE} …"),
                  AIMessage("I checked: the report no longer contains T1078.\n\n" + draft, id="a2")]
        out = check({"messages": resend}, None)
        assert out["messages"][0].text == draft and out["messages"][0].id == "a2" and "jump_to" not in out, out
        assert report_body(resend[:2]) is None  # a first draft is never cut
        # analyst decisions: only a rejected outcome the lookup returned for the alert's own IP grounds the line
        ask = AIMessage("", tool_calls=[{"name": "search_past_incidents", "args": {"ip": "203.0.113.200"}, "id": "p1"}])
        outs = ToolMessage('OUTCOMES (...):\n- 2026-12-01 block rejected: "authorized scanner, our pentest vendor"\n'
                           '- 2026-12-02 block approved (no note)', name="search_past_incidents", tool_call_id="p1")
        alert = HumanMessage("SIEM alert: failed SSH logins from 203.0.113.200")
        ok_line = 'Analyst decision: 2026-12-01: \u201cAuthorized scanner,  our pentest vendor\u201d\nTECHNIQUES: none'
        assert grounding([alert, ask, outs, AIMessage(ok_line)])["unsourced_decisions"] == set()
        assert grounding([alert, AIMessage(ok_line)])["unsourced_decisions"]  # no lookup
        other = HumanMessage("SIEM alert: failed SSH logins from 203.0.113.201")  # a neighbour: not its decision
        assert grounding([other, ask, outs, AIMessage(ok_line)])["unsourced_decisions"]
        assert grounding([alert, ask, outs, AIMessage("Analyst decision: approved\nTECHNIQUES: none")])["unsourced_decisions"]
        later = ToolMessage('OUTCOMES (...):\n- 2026-12-13 block approved: "scanner contract ended"\n'
                            '- 2026-12-01 block rejected: "authorized scanner, our pentest vendor"',
                            name="search_past_incidents", tool_call_id="p1")  # newest first: the approval wins
        assert grounding([alert, ask, later, AIMessage(ok_line)])["unsourced_decisions"]
        sent = check({"messages": [alert, ask, outs, AIMessage("Analyst decision: our scanner\nTECHNIQUES: none")]}, None)
        assert sent["jump_to"] == "model" and "analyst decision" in sent["messages"][-1].text, sent
        capped = [alert, *[HumanMessage(f"{GROUNDING_NOTE} …")] * MAX_REGROUNDS,
                  AIMessage("**Analyst decision: our scanner.**\nTECHNIQUES: none")]
        # item 7b: the cut decision line was the only reason for "none": the closing line says unverified instead
        assert check({"messages": capped}, None)["messages"][0].text == f"{REDACTED}\n{UNVERIFIED}"
        assert unverified("Analyst decision: x\n**TECHNIQUES:** none.") == f"Analyst decision: x\n{UNVERIFIED}"
        mapped = "x\nTECHNIQUES: T1110.001"  # techniques mapped from the log stay; no line: nothing to replace
        assert unverified(mapped) == mapped and unverified("no closing line") == "no closing line"
        assert unverified("TECHNIQUES: none\nTECHNIQUES: T1110") == "TECHNIQUES: none\nTECHNIQUES: T1110"  # last line
        ids_only = [alert, *[HumanMessage(f"{GROUNDING_NOTE} …")] * MAX_REGROUNDS, AIMessage("T1078 seen\nTECHNIQUES: none")]
        assert check({"messages": ids_only}, None)["messages"][0].text.endswith("TECHNIQUES: none")  # no decision cut
        assert report_body([*resend[:3], AIMessage("Rewritten opening, T1078 gone.\n" + draft[30:], id="a3")]) is None
        # facts (05b L4): grounded only by a FACTS line the lookup listed for the alert's own IP
        fact = ToolMessage("FACTS (...):\n- Fact 203.0.113.192/28 (trusted until 2027-01-01): the vendor's scanner",
                           name="search_past_incidents", tool_call_id="p1")
        cites = AIMessage('**Fact 203.0.113.192/28:** "the vendor\'s scanner"\nTECHNIQUES: none')
        assert grounding([alert, ask, fact, cites])["unsourced_decisions"] == set()
        assert grounding([alert, ask, outs, cites])["unsourced_decisions"]  # no FACTS line returned
        assert grounding([other, ask, fact, cites])["unsourced_decisions"]  # looked up for another IP
        wider = AIMessage('Fact 203.0.113.0/24: "the vendor\'s scanner"\nTECHNIQUES: none')  # not the listed range
        assert grounding([alert, ask, fact, wider])["unsourced_decisions"] == {wider.text.splitlines()[0]}
        # missing History line: only when the lookup found past reports for the alert's own IP (2026-12-28 CI traces)
        seen = ToolMessage("2 past incident(s) mention 203.0.113.45; newest 2:\n\nTriaged ...", name="search_past_incidents",
                           tool_call_id="h1")
        alert45 = HumanMessage("SIEM alert: failed SSH logins from 203.0.113.45")
        heading = AIMessage("**History**\n2026-11-10: a past report mapped T1078.\nTECHNIQUES: T1110.001")
        assert missing_history([alert45, seen, heading])
        assert not missing_history([alert45, seen, AIMessage("**History:** 2026-11-10: mapped T1078.\nTECHNIQUES: none")])
        assert not missing_history([HumanMessage("alert from 198.51.100.7"), seen, heading])  # a neighbour's past
        none_seen = ToolMessage("No past incidents mention 203.0.113.45.", name="search_past_incidents", tool_call_id="h2")
        assert not missing_history([alert45, none_seen, heading])
        assert "History:" in check({"messages": [alert45, seen, heading]}, None)["messages"][-1].text
        # the supervisor's writer: findings, draft, note, resend that answers the note first (the CI trace's shape)
        w1 = "Four failed SSH password attempts came from 203.0.113.45.\n\n**Evidence**\n...\nTECHNIQUES: T1110.001"
        writer = [HumanMessage("Findings: ..."), AIMessage(w1, id="w1"), HumanMessage(GROUNDING_NOTE + " ..."),
                  AIMessage("T1078 and T1053.003 are not in the report.\n\nOne sentence: " + w1, id="w2")]
        assert report_body(writer) == w1
        # node retries: a connection error is retried under OUTAGE_RETRY's attempts, anything else under the default
        from langgraph.graph import START, StateGraph
        from typing_extensions import TypedDict

        class St(TypedDict, total=False):
            n: int

        def flaky(errors):
            tries = []

            def node(state):
                tries.append(1)
                if len(tries) <= len(errors):
                    raise errors[len(tries) - 1]
                return {"n": len(tries)}
            return node, tries
        fast = [p._replace(initial_interval=0, jitter=False) for p in NODE_RETRIES]  # same policies, no waiting
        down = anthropic.APIConnectionError(request=__import__("httpx").Request("POST", "https://api.anthropic.com"))
        node, tries = flaky([down] * 5)  # five failures in a row: still inside the outage policy's 6 attempts
        g = StateGraph(St)
        g.add_node("n", node, retry_policy=fast)
        g.add_edge(START, "n")
        assert g.compile().invoke({})["n"] == 6 and len(tries) == 6
        node, tries = flaky([ValueError("bad")])
        g = StateGraph(St)
        g.add_node("n", node, retry_policy=fast)
        g.add_edge(START, "n")
        try:
            g.compile().invoke({})
            raise AssertionError("ValueError must not be retried")
        except ValueError:
            assert len(tries) == 1
        waits = [min(OUTAGE_RETRY.max_interval, OUTAGE_RETRY.initial_interval * OUTAGE_RETRY.backoff_factor ** k)
                 for k in range(OUTAGE_RETRY.max_attempts - 1)]
        assert waits == [5, 10, 20, 40, 60] and NODE_RETRIES[0] is OUTAGE_RETRY
        print("ok")
    else:  # the old entry point: run the demo alerts through the pipeline graph
        from pipeline import main
        asyncio.run(main())