"""Week 10: how a killed 06 run is resumed, and the kill itself.

Three recoveries. Checkpoint recovery resumes the thread with None (no new message). The other two start a new
conversation in the same workspace with a resume message; "files + progress" also gets the code-written progress
file. The two messages share their wording word for word and differ only by the progress sentence, so the message
isn't a second variable; `messages()` is saved with the results, since the message is part of what differs.
"""
import hashlib
import os
from langchain_core.callbacks import AsyncCallbackHandler

RECOVERIES = ("files", "progress", "checkpoint")
SHARED = ("Your previous run on this task was interrupted before it finished. Its files are in /workspace/: check "
          "what is already there before you research or write anything, then finish the task.")
PROGRESS = (" /workspace/progress.json was written by code during that run: the planned todos as you claimed them, "
            "and each researcher's status, verified only if it returned and its notes file exists.")


def resume_message(recovery: str, topic: str) -> str | None:
    """The input for the resumed run: None for the checkpoint (the thread continues), else topic + message."""
    if recovery == "checkpoint":
        return None
    return f"{topic}\n\n{SHARED}" + (PROGRESS if recovery == "progress" else "")


def messages(topic: str) -> dict:
    """What each recovery is told, exactly, with a hash of the shared wording: saved with every result."""
    return {"shared_sha": hashlib.sha256(SHARED.encode()).hexdigest()[:12],
            **{r: resume_message(r, topic) for r in RECOVERIES}}


class KillAt(AsyncCallbackHandler):
    """Dies like a crash (os._exit: no finally blocks, no flushes, no saver cleanup) when a tool call ends that
    matches: `tool` by name, optionally `who` (lead | researcher) and a `path` prefix in its arguments. The tool has
    run by then (a write is on disk), but LangGraph hasn't saved its step: the kill lands between the two records."""

    def __init__(self, tool: str, who: str = "", path: str = "", nth: int = 1, code: int = 9):
        self.tool, self.who, self.path, self.nth, self.code = tool, who, path, nth, code
        self.seen, self.starts = 0, {}

    async def on_tool_start(self, serialized, input_str, *, run_id, inputs=None, metadata=None, **kwargs):
        self.starts[run_id] = ((serialized or {}).get("name"), (metadata or {}).get("lc_agent_name") or "lead",
                               str((inputs or {}).get("file_path", "")))

    async def on_tool_end(self, output, *, run_id, **kwargs):
        name, who, path = self.starts.pop(run_id, (None, "", ""))
        if name == self.tool and (not self.who or who == self.who) and path.startswith(self.path):
            self.seen += 1
            if self.seen == self.nth:
                os._exit(self.code)
