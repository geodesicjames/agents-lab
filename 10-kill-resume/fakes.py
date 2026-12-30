"""Week 10: stateless fake chat models for the no-model checks, and a scripted lead and researcher for 06's agent.

A resumed run is a new process. A fake that replays a fixed list of replies would restart at its first reply, so each
of these decides its reply from the messages it is given: after a resume it answers the same as before the kill.
"""
import json
import os
from pathlib import Path

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

FAKE_MODEL = "claude-haiku-5-5"  # priced in agents_lab.usage, so logged_cost() sums the fake usage
USAGE = {"input_tokens": 1000, "output_tokens": 100, "total_tokens": 1100}


class Stateless(GenericFakeChatModel):
    """A fake chat model whose reply depends only on its input, through `reply(messages)`; every reply carries fixed
    usage and a model name, as a real one does. `log`: a JSONL file that gets one line per call (who, and how many
    tool results it saw), written before the reply, so a check can count calls across processes."""
    reply: object = None
    who: str = ""
    log: str = ""
    messages: object = iter(())

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        msg = self.reply(messages)
        msg.usage_metadata, msg.response_metadata = dict(USAGE), {"model_name": FAKE_MODEL}
        if self.log:
            with Path(self.log).open("a") as f:
                f.write(json.dumps({"model": self.who or role(messages), "tools_seen": len(tool_names(messages)),
                                    "pid": os.getpid()}) + "\n")
        return ChatResult(generations=[ChatGeneration(message=msg)])

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._generate(messages, stop, run_manager, **kwargs)


def tool_names(messages) -> list[str]:
    return [m.name for m in messages if isinstance(m, ToolMessage)]


def role(messages) -> str:
    system = next((m.text for m in messages if isinstance(m, SystemMessage)), "")
    return "researcher" if "You research one question" in system else "lead"


def call(name: str, i: int, **args) -> AIMessage:
    return AIMessage("", tool_calls=[{"id": f"{name}-{i}", "name": name, "args": args}])


NOTES = "/workspace/notes/auth.md"
TOPICS = [("authentication (sshd, sudo)", "auth"), ("web server requests (nginx)", "web"),
          ("scheduled jobs (cron, systemd)", "cron")]


def scripted(researchers: int = 1):
    """06's lead and researcher, scripted (one model serves both, as in research.py: the researcher inherits it).
    Lead: plan, `researchers` task calls in one step (they run in parallel), write the report, answer. Researcher:
    grep, write its notes, edit them, reply. Researcher i covers TOPICS[i] and writes notes/<slug>.md (auth.md
    when there is one)."""
    def reply(messages) -> AIMessage:
        seen = tool_names(messages)
        if role(messages) == "researcher":
            question = next((m.text for m in messages if m.type == "human"), "")
            notes = NOTES if researchers == 1 else next(f"/workspace/notes/{slug}.md" for todo, slug in TOPICS
                                                        if todo in question)
            if "grep_log" not in seen:
                return call("grep_log", 1, pattern="sshd")
            if "write_file" not in seen:
                return call("write_file", 2, file_path=notes, content="draft: failed SSH logins from 203.0.113.45\n")
            if "edit_file" not in seen:
                return call("edit_file", 3, file_path=notes, old_string="draft:", new_string="final:")
            return AIMessage(f"{notes.rsplit('/', 1)[-1]}: failed SSH logins from 203.0.113.45 reviewed")
        if "write_todos" not in seen:
            # as the pilot's leads did: one todo per log source, then one for the report (not research)
            return call("write_todos", 1, todos=[{"content": f"Research {todo}", "status": "in_progress"}
                                                 for todo, _ in TOPICS[:researchers]] +
                        [{"content": "Read the notes, write /workspace/report.md", "status": "pending"}])
        if "task" not in seen:
            questions = ["Which SSH logins failed or succeeded on 2026-11-24? Authentication (sshd, sudo)"] \
                if researchers == 1 else [f"Research {todo} on 2026-11-24" for todo, _ in TOPICS[:researchers]]
            return AIMessage("", tool_calls=[{"id": f"task-{i}", "name": "task", "args": {
                "description": q, "subagent_type": "researcher"}} for i, q in enumerate(questions, 1)])
        if "write_file" not in seen:
            return call("write_file", 3, file_path="/workspace/report.md",
                        content="# Brief\n\nFailed SSH logins from 203.0.113.45; details in the notes.\n")
        return AIMessage("Failed SSH logins reviewed.\nResearch in the notes.\n/workspace/report.md")
    return reply


research_agent = scripted(1)
