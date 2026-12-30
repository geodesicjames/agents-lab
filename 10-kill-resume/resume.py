"""Week 10: how a killed 06 run is resumed, and the kill itself.

Three recoveries. Checkpoint recovery resumes the thread with None (no new message). The other two start a new
conversation in the same workspace with a resume message; "files + progress" also gets the code-written progress
file. The two messages share their wording word for word and differ only by the progress sentence, so the message
isn't a second variable; `messages()` is saved with the results, since the message is part of what differs.
"""
import hashlib
import os
from pathlib import Path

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
    """Dies like a crash (os._exit: no finally blocks, no flushes, no saver cleanup) when the `nth` tool call that
    matches ends: `tool` by name (None: any tool not in `exclude`), optionally `who` (lead | researcher) and a `path`
    prefix in its arguments. The tool has run by then (a write is on disk), but LangGraph hasn't saved its step: the
    kill lands between the two records. A call that came back as an error isn't counted. `no_notes`: a workspace;
    count only while its notes/ folder is empty (kill point a: midway through research, before any notes exist).
    If it never fires, the run completes and the caller sees exit 0 ("no kill")."""

    def __init__(self, tool: str | None, who: str = "", path: str = "", nth: int = 1, code: int = 9,
                 exclude: tuple = (), no_notes: Path | None = None):
        self.tool, self.who, self.path, self.nth, self.code = tool, who, path, nth, code
        self.exclude, self.no_notes = set(exclude), no_notes
        self.seen, self.starts = 0, {}

    async def on_tool_start(self, serialized, input_str, *, run_id, inputs=None, metadata=None, **kwargs):
        self.starts[run_id] = ((serialized or {}).get("name"), (metadata or {}).get("lc_agent_name") or "lead",
                               str((inputs or {}).get("file_path", "")))

    async def on_tool_end(self, output, *, run_id, **kwargs):
        name, who, path = self.starts.pop(run_id, (None, "", ""))
        if getattr(output, "status", "") == "error" or name is None:
            return
        if (self.tool is None and name in self.exclude) or (self.tool is not None and name != self.tool):
            return
        if (self.who and who != self.who) or not path.startswith(self.path):
            return
        if self.no_notes is not None and any((self.no_notes / "notes").glob("*")):
            return
        self.seen += 1
        if self.seen == self.nth:
            os._exit(self.code)
