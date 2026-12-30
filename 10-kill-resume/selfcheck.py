"""Week 10 self-checks for 06's resume parameters. No model calls: 06's real agent (research.run) with the scripted
fakes in fakes.py, a fake grep_log, and Postgres for the cross-process checks; every thread is deleted afterwards.

    uv run python 10-kill-resume/selfcheck.py
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "06-deep-agents")]
os.environ["LANGSMITH_TRACING"] = "false"  # fake models: nothing worth tracing

from dotenv import load_dotenv  # noqa: E402
from langchain_core.tools import tool  # noqa: E402

load_dotenv(HERE.parent / ".env")  # POSTGRES_URI
import fakes  # noqa: E402
import research  # noqa: E402
from resume import PROGRESS, RECOVERIES, SHARED, KillAt, messages, resume_message  # noqa: E402

TOPIC = research.TOPIC


@tool
def grep_log(pattern: str) -> str:
    """Fake log search."""
    return "2026-11-24T03:01:12Z host=db01 sshd[1]: Failed password for postgres from 203.0.113.45 port 1 ssh2"


def records(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


async def one_run(workspace: Path, thread: str | None, resume: bool, kill: str = "", checkpointer=None) -> dict:
    return await research.run(None if resume else TOPIC, verbose=False, workspace=workspace, thread_id=thread,
                              resume=resume, checkpointer=checkpointer, run_log=workspace / "harness" / "runlog.jsonl",
                              progress_file=workspace / "harness" / "progress.json", model=fakes.Stateless(
                                  reply=fakes.research_agent), tools=[grep_log],
                              callbacks=[KillAt("edit_file", "researcher")] if kill == "edit_file" else [])


async def child(workspace: Path, thread: str, resume: bool, kill: str) -> None:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    async with AsyncPostgresSaver.from_conn_string(os.environ["POSTGRES_URI"]) as saver:
        await saver.setup()
        await one_run(workspace, thread, resume, kill, saver)


async def delete_thread(thread: str) -> None:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    async with AsyncPostgresSaver.from_conn_string(os.environ["POSTGRES_URI"]) as saver:
        await saver.adelete_thread(thread)


def check_messages() -> None:
    m = messages(TOPIC)
    assert m["checkpoint"] is None and resume_message("checkpoint", TOPIC) is None
    assert m["files"] == f"{TOPIC}\n\n{SHARED}" and m["progress"] == m["files"] + PROGRESS  # same shared wording
    assert set(m) == {"shared_sha", *RECOVERIES} and len(m["shared_sha"]) == 12


async def check_in_process() -> None:
    """A whole fake run: report and notes on disk, the durable log, the progress mirror, logged cost."""
    from langgraph.checkpoint.memory import InMemorySaver
    ws = Path(tempfile.mkdtemp()) / "run"
    r = await one_run(ws, "t-local", False, checkpointer=InMemorySaver())
    assert (ws / "report.md").exists() and (ws / "notes" / "auth.md").read_text().startswith("final:")
    log = records(ws / "harness" / "runlog.jsonl")
    models = [x for x in log if x["t"] == "model"]
    assert [x["who"] for x in models] == ["lead", "lead", "researcher", "researcher", "researcher", "researcher",
                                          "lead", "lead"], [x["who"] for x in models]
    starts = [(x["name"], x["who"]) for x in log if x["t"] == "tool_start"]
    assert ("task", "lead") in starts and ("edit_file", "researcher") in starts, starts
    assert all(any(e["t"] == "tool_end" and e["run"] == s["run"] for e in log) for s in log if s["t"] == "tool_start")
    usd, n = research.logged_cost(ws / "harness" / "runlog.jsonl")
    assert n == len(models) == len(r["sizes"]) and usd and usd > 0, (n, usd)
    progress = json.loads((ws / "harness" / "progress.json").read_text())
    assert progress["todos"] == [{"content": "Research authentication (sshd, sudo)", "claimed": "in_progress"},
                                {"content": "Read the notes, write /workspace/report.md", "claimed": "pending"}], progress
    [entry] = progress["research"].values()
    assert entry["status"] == "returned" and entry["verified"] and entry["notes"] == [fakes.NOTES], entry
    assert entry["runs"] == 1
    assert json.loads((ws / "harness" / "run.json").read_text())["thread_id"] == "t-local"
    # the thread is paired with this workspace: another thread can't resume here, nor start
    for thread, resume in (("t-other", True), ("t-other", False)):
        try:
            await one_run(ws, thread, resume, checkpointer=InMemorySaver())
            raise AssertionError(f"accepted {thread} (resume={resume}) in t-local's workspace")
        except RuntimeError as e:
            assert "belongs to thread t-local" in str(e), e
    fresh = Path(tempfile.mkdtemp()) / "new"
    try:  # resuming a folder with no record can't be checked
        await one_run(fresh, "t-x", True, checkpointer=InMemorySaver())
        raise AssertionError("resumed without harness/run.json")
    except RuntimeError as e:
        assert "no harness/run.json" in str(e), e
    research.paired(fresh, None, False)  # a files recovery (no checkpointer) in an unpaired folder: recorded, no thread
    assert json.loads((fresh / "harness" / "run.json").read_text())["thread_id"] is None


def check_kill_inside_edit_file() -> None:
    """Killed after edit_file has changed the notes but before its step is saved: the resumed researcher reruns
    edit_file, which no longer finds "draft:" and gets a tool error (not a crash), then finishes."""
    ws, thread = Path(tempfile.mkdtemp()) / "run", f"probe-{uuid.uuid4().hex[:8]}"
    cmd = [sys.executable, __file__, "--child", str(ws), thread]
    try:
        first = subprocess.run([*cmd, "--kill", "edit_file"])
        assert first.returncode == 9, first.returncode
        assert (ws / "notes" / "auth.md").read_text().startswith("final:")  # the edit was on disk at the kill
        assert not (ws / "report.md").exists()
        second = subprocess.run([*cmd, "--resume"], capture_output=True, text=True)
        assert second.returncode == 0, second.stderr[-3000:]
    finally:
        asyncio.run(delete_thread(thread))
    log = records(ws / "harness" / "runlog.jsonl")
    pids = sorted({x["pid"] for x in log}, key=[x["pid"] for x in log].index)
    assert len(pids) == 2, pids
    after = [x for x in log if x["pid"] == pids[1]]
    edits = [x for x in after if x["t"] == "tool_end" and x["name"] == "edit_file"]
    assert edits and edits[0]["error"], edits  # the rerun edit_file came back as an error ToolMessage
    assert (ws / "report.md").exists() and (ws / "notes" / "auth.md").read_text().count("final:") == 1
    first_calls = [x for x in log if x["pid"] == pids[0] and x["t"] == "model"]
    usd, n = research.logged_cost(ws / "harness" / "runlog.jsonl")
    assert n == len([x for x in log if x["t"] == "model"]) and len(first_calls) == 5, (n, len(first_calls))
    assert [x["who"] for x in after if x["t"] == "model"] == ["researcher", "lead", "lead"]  # no step repeated
    [entry] = json.loads((ws / "harness" / "progress.json").read_text())["research"].values()
    assert entry["verified"] and entry["notes"] == [fakes.NOTES] and entry["runs"] == 2, entry  # same file, continued


if __name__ == "__main__":
    if "--child" in sys.argv:
        a = sys.argv
        asyncio.run(child(Path(a[2]), a[3], "--resume" in a, a[a.index("--kill") + 1] if "--kill" in a else ""))
        sys.exit()
    check_messages()
    asyncio.run(check_in_process())
    check_kill_inside_edit_file()
    print("ok")
