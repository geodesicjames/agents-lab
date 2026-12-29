"""Week 10, before building: what does a hard kill cost a deep agent's researchers under a checkpointer?

No model calls: a real `create_deep_agent` with stateless fake models (fakes.Stateless), a Postgres checkpointer
(`POSTGRES_URI`, the agents_lab db) with `durability="sync"`, and a kill (`os._exit`, no cleanup) in a subprocess; a
second process resumes the same thread with `ainvoke(None, config)`. Every probe thread is deleted afterwards.

    one          one researcher, killed inside its second tool call
    parallel     two researchers started in one step: "fast" finishes, then the kill lands inside "slow"
                 returned  the kill inside the callback as fast's task call returns: its result can't be saved yet
                 finish    the kill at slow's first chance after fast's task call has returned
                 landed    the kill once fast's result is in Postgres (checked in checkpoint_writes)

In langgraph 1.3.6, durability="sync" waits only for the step's checkpoint (pregel/main.py:3618); a finished
parallel task's writes are submitted in the background (pregel/_loop.py:544-573), so a kill right after one task
finishes can lose its result. Fast has its own checkpoints, so losing the result should cost little. Measured 2026-12-29 (3 runs per variant):
nothing of fast reruns in any variant, though at "returned" its result was not saved; "finish" never hit the window
(the event loop runs slow only after the background write has landed).

    uv run python 10-kill-resume/probe_subagent.py [--repeat 3]
"""
import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from dotenv import load_dotenv
from langchain_core.callbacks import AsyncCallbackHandler
from langchain_core.messages import AIMessage
from langchain_core.tools import tool

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakes import Stateless, tool_names  # noqa: E402

load_dotenv(Path(__file__).resolve().parent.parent / ".env")  # POSTGRES_URI; nothing here calls a model
os.environ["LANGSMITH_TRACING"] = "false"  # fake models: nothing worth tracing
LOG = Path(os.environ.get("PROBE_LOG", tempfile.gettempdir() + "/probe.log"))
FAST_RESULT = "fast findings: one step"


def logline(**rec) -> None:
    with LOG.open("a") as f:
        f.write(json.dumps({**rec, "pid": os.getpid()}) + "\n")


def lead(messages):
    if tool_names(messages):
        return AIMessage("report: done")
    calls = [("researcher", "t1")] if os.environ["PROBE"] == "one" else [("fast", "t1"), ("slow", "t2")]
    return AIMessage("", tool_calls=[{"id": i, "name": "task", "args": {"description": f"research ({kind})",
                                                                         "subagent_type": kind}} for kind, i in calls])


def researcher(messages):  # step 1, step 2, then its findings
    n = len(tool_names(messages))
    if n < 2:
        return AIMessage("", tool_calls=[{"id": f"s{n + 1}", "name": "step", "args": {"n": n + 1}}])
    return AIMessage("findings: two steps")


def fast(messages):
    if not tool_names(messages):
        return AIMessage("", tool_calls=[{"id": "f1", "name": "fast_step", "args": {}}])
    return AIMessage(FAST_RESULT)


def slow(messages):
    if not tool_names(messages):
        return AIMessage("", tool_calls=[{"id": "w1", "name": "slow_step", "args": {}}])
    return AIMessage("slow findings: one step")


@tool
def step(n: int) -> str:
    """One research step; logged, and the process dies inside step KILL_AT."""
    logline(step=n)
    if os.environ.get("KILL_AT") == str(n):
        os._exit(9)
    return f"step {n} ok"


@tool
def fast_step() -> str:
    """The fast researcher's one step."""
    logline(step="fast")
    return "fast step ok"


async def landed(thread: str) -> bool:
    """Is fast's task result saved in the parent graph's pending writes?"""
    import psycopg
    async with await psycopg.AsyncConnection.connect(os.environ["POSTGRES_URI"]) as conn:
        cur = await conn.execute("select count(*) from checkpoint_writes where thread_id = %s and checkpoint_ns = '' "
                                 "and position(%s::bytea in blob) > 0", (thread, FAST_RESULT.encode()))
        return (await cur.fetchone())[0] > 0


@tool
async def slow_step() -> str:
    """The slow researcher's step: on the first run it waits for fast, then the process dies (KILL=finish|landed)."""
    logline(step="slow")
    kill = os.environ.get("KILL")
    if kill:
        marker = LOG.with_suffix(".fast-returned")
        for _ in range(20000):  # ≤ 20 s
            if kill != "returned" and marker.exists() and (kill == "finish" or await landed(os.environ["THREAD"])):
                logline(killed=kill, fast_saved=await landed(os.environ["THREAD"]))
                os._exit(9)
            await asyncio.sleep(0.001)
        raise RuntimeError("fast never finished")
    return "slow step ok"


class FastReturned(AsyncCallbackHandler):
    """Marks the moment fast's task call returns (before LangGraph has saved its result)."""

    async def on_tool_end(self, output, *, name=None, **kwargs):
        if name == "task" and FAST_RESULT in str(output):
            if os.environ.get("KILL") == "returned":
                logline(killed="returned", fast_saved=await landed(os.environ["THREAD"]))
                os._exit(9)
            LOG.with_suffix(".fast-returned").touch()


async def run(thread: str, resume: bool) -> str:
    from deepagents import create_deep_agent
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    async with AsyncPostgresSaver.from_conn_string(os.environ["POSTGRES_URI"]) as saver:
        await saver.setup()
        model = lambda reply, who: Stateless(reply=reply, who=who, log=str(LOG))  # noqa: E731
        subagents = [{"name": "researcher", "description": "researches one IP", "system_prompt": "research",
                      "model": model(researcher, "researcher"), "tools": [step]}] if os.environ["PROBE"] == "one" \
            else [{"name": "fast", "description": "quick", "system_prompt": "fast", "model": model(fast, "fast"),
                   "tools": [fast_step]},
                  {"name": "slow", "description": "slow", "system_prompt": "slow", "model": model(slow, "slow"),
                   "tools": [slow_step]}]
        agent = create_deep_agent(model(lead, "lead"), [], checkpointer=saver, subagents=subagents)
        config = {"configurable": {"thread_id": thread}, "callbacks": [FastReturned()]}
        out = await agent.ainvoke(None if resume else {"messages": [{"role": "user", "content": "go"}]}, config,
                                  durability="sync")
        return out["messages"][-1].text


async def cleanup() -> int:
    """Delete every probe thread (this run's and any left by an older one)."""
    import psycopg
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    async with await psycopg.AsyncConnection.connect(os.environ["POSTGRES_URI"]) as conn:
        threads = [r[0] for r in await (await conn.execute(
            "select distinct thread_id from checkpoints where thread_id like 'probe-%'")).fetchall()]
    async with AsyncPostgresSaver.from_conn_string(os.environ["POSTGRES_URI"]) as saver:
        for t in threads:
            await saver.adelete_thread(t)
    return len(threads)


def probe(kind: str, kill: str = "") -> dict:
    """One kill and resume; returns what ran in each process."""
    thread, log = f"probe-{uuid.uuid4().hex[:8]}", Path(tempfile.mkdtemp()) / "probe.log"
    env = {**os.environ, "PROBE_LOG": str(log), "PROBE": kind, "THREAD": thread}
    first = subprocess.run([sys.executable, __file__, "--child", thread],
                           env={**env, "KILL_AT": "2"} if kind == "one" else {**env, "KILL": kill})
    assert first.returncode == 9, f"the first run should die, got exit {first.returncode}"
    second = subprocess.run([sys.executable, __file__, "--child", thread, "--resume"], env=env,
                            capture_output=True, text=True)
    assert second.returncode == 0, second.stderr[-2000:]
    assert second.stdout.strip().endswith("report: done"), second.stdout
    recs = [json.loads(x) for x in log.read_text().splitlines()]
    pids = sorted({r["pid"] for r in recs}, key=[r["pid"] for r in recs].index)
    after = [r for r in recs if r["pid"] == pids[-1]]
    killed = next((r for r in recs if "killed" in r), {})
    return {"steps": [r["step"] for r in recs if "step" in r],
            "rerun_models": [r["model"] for r in after if "model" in r],
            "rerun_steps": [r["step"] for r in after if "step" in r], "fast_saved": killed.get("fast_saved")}


def main(repeat: int) -> None:
    try:
        for _ in range(repeat):
            one = probe("one")
            print(f"one researcher: steps {one['steps']}")
            # pinned 2026-12-29 (deepagents 0.7.55, langgraph 1.3.6), 3/3: the researcher resumes from its own
            # checkpoint; only the tool call it died inside runs again. A version that changes this fails here
            assert one["steps"] == [1, 2, 2], one
        for kill in ("returned", "finish", "landed"):
            for _ in range(repeat):
                p = probe("parallel", kill)
                print(f"parallel, kill at {kill:6}: fast's result saved at the kill: {p['fast_saved']}; after resume "
                      f"model calls {p['rerun_models']}, steps {p['rerun_steps']}")
                # pinned 2026-12-29, 3/3 per variant: nothing of fast reruns, not even when its result was lost at the
                # kill ("returned"): the rerun task call finds fast's subgraph at its final checkpoint and returns it
                assert "fast" not in p["rerun_steps"] and "fast" not in p["rerun_models"], p
                assert p["fast_saved"] is (kill != "returned"), p  # "returned" really lands in the window
    finally:
        print(f"deleted {asyncio.run(cleanup())} probe thread(s)")


if __name__ == "__main__":
    if "--child" in sys.argv:
        print(asyncio.run(run(sys.argv[2], "--resume" in sys.argv)))
    else:
        parser = argparse.ArgumentParser()
        parser.add_argument("--repeat", type=int, default=3)
        main(parser.parse_args().repeat)
