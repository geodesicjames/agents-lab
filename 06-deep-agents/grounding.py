"""Grounding for the deep research agent, one check per hop a claim travels:

    tool results ──NotesGuard──▶ /workspace/notes/*.md ──ReportCheck──▶ /workspace/report.md

NotesGuard (researcher): a write to /workspace/notes/ that names a technique or mitigation ID the researcher's own
search_mitre_attack / mitigations_for calls never returned is refused, with the reason as the tool result.
ReportCheck (lead): the final report may cite only IDs and links that are in the notes, and every log line it quotes
must exist verbatim in the log. Otherwise the lead gets it back, like 05's GroundingCheck.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "05-multi-agent"))  # reuse 05's ID patterns

from langchain.agents.middleware import AgentMiddleware, hook_config  # noqa: E402
from langchain_core.messages import HumanMessage, ToolMessage  # noqa: E402

from agent import GROUNDING_NOTE, MAX_REGROUNDS, MITIGATION_ID, TECHNIQUE_ID, TECHNIQUE_URL  # noqa: E402

LOG = Path(__file__).parent.parent / "03-MCP" / "data" / "sample.log"
LOG_LINE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ host=")  # a quoted line, as the log writes it
NOTES = "/workspace/notes/"
INLINE = re.compile(r"`([^`\n]+)`")


def unsupported(text: str, techniques_src: str, mitigations_src: str) -> set[str]:
    """IDs and technique links in `text` that their source never contained."""
    return ((set(TECHNIQUE_ID.findall(text)) - set(TECHNIQUE_ID.findall(techniques_src)))
            | (set(TECHNIQUE_URL.findall(text)) - set(TECHNIQUE_URL.findall(techniques_src)))
            | (set(MITIGATION_ID.findall(text)) - set(MITIGATION_ID.findall(mitigations_src))))


def misquoted(text: str, log_lines: set[str]) -> list[str]:
    """Quoted log lines that aren't in the log. Shortened quotes ("…", "...") are skipped: they don't claim to be whole."""
    # code-block lines, plus inline `…` spans anywhere in a line ("- `2026-… ssh2` (the alerted login)")
    quoted = [*(ln.strip().strip("`") for ln in text.splitlines()), *INLINE.findall(text)]
    return [q for q in quoted if LOG_LINE.match(q) and "..." not in q and "…" not in q and q not in log_lines]


def tool_text(messages: list, name: str) -> str:
    return " ".join(m.text for m in messages if isinstance(m, ToolMessage) and m.name == name)


class NotesGuard(AgentMiddleware):
    """Researcher: refuse a notes write that cites an ID its own ATT&CK tools didn't return."""

    def _refusal(self, request) -> ToolMessage | None:
        call = request.tool_call
        args = call["args"]
        if call["name"] not in ("write_file", "edit_file") or not str(args.get("file_path", "")).startswith(NOTES):
            return None
        messages = request.state["messages"]  # this agent's own state: the researcher's tool results so far
        # T-IDs only from search, M-IDs only from mitigations_for: mitigations_for echoes the T-ID it's given
        bad = unsupported(args.get("content") or args.get("new_string") or "",
                          tool_text(messages, "search_mitre_attack"), tool_text(messages, "mitigations_for"))
        if not bad:
            return None
        return ToolMessage(
            f"Not written: the notes name {', '.join(sorted(bad))}, which search_mitre_attack (techniques) or "
            "mitigations_for (mitigations) did not return in this investigation. Look it up, or remove the ID or link "
            "and describe it in words, then write the file again.",
            tool_call_id=call["id"], name=call["name"], status="error")

    def wrap_tool_call(self, request, handler):
        return self._refusal(request) or handler(request)

    async def awrap_tool_call(self, request, handler):
        return self._refusal(request) or await handler(request)


class ReportCheck(AgentMiddleware):
    """Lead: before the final answer goes out, check report.md against the notes and the log."""

    def __init__(self, workspace: Path, log: Path = LOG):
        super().__init__()
        self.workspace, self.log = workspace, log

    def problems(self) -> list[str]:
        report = self.workspace / "report.md"
        if not report.exists():
            return ["There is no /workspace/report.md yet: write the report there."]
        text = report.read_text()
        notes = " ".join(p.read_text() for p in sorted((self.workspace / "notes").glob("*.md")))
        out = []
        if bad := unsupported(text, notes, notes):
            out.append(f"The report names {', '.join(sorted(bad))}, which no notes file contains. Use only IDs and "
                       "links from the notes; ask the researcher if something is missing.")
        if bad_lines := misquoted(text, set(self.log.read_text().splitlines())):
            out.append("These quoted log lines are not in the log exactly as written: "
                       + "; ".join(bad_lines[:3]) + ". Quote log lines verbatim from the notes.")
        return out

    @hook_config(can_jump_to=["model"])
    def after_model(self, state, runtime):
        messages = state["messages"]
        if messages[-1].tool_calls:  # still working: only the final answer triggers the check
            return None
        tries = sum(m.type == "human" and m.text.startswith(GROUNDING_NOTE) for m in messages)
        if tries >= MAX_REGROUNDS or not (found := self.problems()):
            return None
        note = f"{GROUNDING_NOTE} {' '.join(found)} Fix /workspace/report.md, then answer again."
        return {"messages": [HumanMessage(note)], "jump_to": "model"}


if __name__ == "__main__":
    import tempfile
    from types import SimpleNamespace

    from langchain_core.messages import AIMessage

    search = ToolMessage("T1110.001 Password Guessing\nSource: https://attack.mitre.org/techniques/T1110/001/",
                         name="search_mitre_attack", tool_call_id="s")
    mit = ToolMessage("Mitigations for T1078:\n\nM1032 Multi-factor Authentication", name="mitigations_for", tool_call_id="m")
    assert unsupported("T1110.001 M1032", search.text, mit.text) == set()
    assert unsupported("T1078 M1036", search.text, mit.text) == {"T1078", "M1036"}  # T1078 only echoed by mitigations_for

    def request(name, path, text, messages):
        return SimpleNamespace(tool_call={"name": name, "id": "w", "args": {"file_path": path, "content": text}},
                               state={"messages": messages})
    guard, ran = NotesGuard(), []
    out = guard.wrap_tool_call(request("write_file", "/workspace/notes/a.md", "T1190", [search]), lambda r: ran.append(1))
    assert out.status == "error" and "T1190" in out.text and not ran  # refused, never written
    guard.wrap_tool_call(request("write_file", "/workspace/notes/a.md", "T1110.001", [search, mit]), lambda r: ran.append(1))
    guard.wrap_tool_call(request("write_file", "/workspace/report.md", "T1190", []), lambda r: ran.append(1))  # not notes
    assert ran == [1, 1]

    ws = Path(tempfile.mkdtemp())
    (ws / "notes").mkdir()
    (ws / "notes" / "n.md").write_text("T1110.001 https://attack.mitre.org/techniques/T1110/001/ M1032")
    log_line = LOG.read_text().splitlines()[0]
    check = ReportCheck(ws)
    final = {"messages": [AIMessage("done")]}
    assert "no /workspace/report.md" in check.after_model(final, None)["messages"][0].text
    (ws / "report.md").write_text(f"T1110.001 M1032\n```\n{log_line}\n{log_line[:40]}...\n```")
    assert check.after_model(final, None) is None
    (ws / "report.md").write_text(f"T1110.001\n- `{log_line}` (fine)\n- `{log_line.replace('ssh2', 'ssh9')}` (inline)")
    assert "ssh9" in check.after_model(final, None)["messages"][0].text  # inline quote inside a bullet
    (ws / "report.md").write_text(f"T1105 M1032\n`{log_line.replace('ssh2', 'ssh3')}`")
    note = check.after_model(final, None)["messages"][0].text
    assert "T1105" in note and "ssh3" in note, note
    assert check.after_model({"messages": [AIMessage("", tool_calls=[{"name": "ls", "args": {}, "id": "1"}])]}, None) is None
    print("ok")
