"""Week 10, before building: is the researcher subagent (run inside deepagents' `task` tool) checkpointed on its own?

If it is, a hard kill midway through a researcher resumes it from its last step; if not, the resumed lead reruns the
whole `task` call and the researcher starts over. No model calls: a real `create_deep_agent` with stateless fake
models (each decides its reply from the messages it is given, so a new process gives the same answers), a Postgres
checkpointer (`POSTGRES_URI`, the agents_lab db) with `durability="sync"`, and a kill (`os._exit`, no cleanup) inside
the researcher's second tool call, in a subprocess.

    uv run python 10-kill-resume/probe_subagent.py          # prints what reran; asserts the observed behaviour

Answer (2026-12-29, deepagents 0.7.55, langgraph 1.3.6): yes. The subagent is compiled without a checkpointer of its
own, so it inherits the parent's for the `task` call and checkpoints under the call's namespace; after the kill the
lead reruns `task`, and the researcher picks up from its last checkpoint. Only the tool call it died inside reruns.
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from dotenv import load_dotenv
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool

load_dotenv(Path(__file__).resolve().parent.parent / ".env")  # POSTGRES_URI; nothing here calls a model
os.environ["LANGSMITH_TRACING"] = "false"  # fake models: nothing worth tracing


class Stateless(GenericFakeChatModel):
    """A fake chat model whose reply depends only on its input, through `reply(messages)`."""
    reply: object = None
    messages: object = iter(())

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        from langchain_core.outputs import ChatGeneration, ChatResult
        return ChatResult(generations=[ChatGeneration(message=self.reply(messages))])

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._generate(messages, stop, run_manager, **kwargs)


def done_tools(messages) -> int:
    return sum(isinstance(m, ToolMessage) for m in messages)


def lead(messages):  # one task call, then a final answer
    if not done_tools(messages):
        return AIMessage("", tool_calls=[{"id": "t1", "name": "task", "args": {
            "description": "research 203.0.113.45", "subagent_type": "researcher"}}])
    return AIMessage("report: done")


def researcher(messages):  # step 1, step 2, then its findings
    n = done_tools(messages)
    if n < 2:
        return AIMessage("", tool_calls=[{"id": f"s{n + 1}", "name": "step", "args": {"n": n + 1}}])
    return AIMessage("findings: two steps")


LOG = Path(os.environ.get("PROBE_LOG", tempfile.gettempdir() + "/probe.log"))


@tool
def step(n: int) -> str:
    """One research step; logged, and the process dies inside step KILL_AT (a crash, no cleanup)."""
    with LOG.open("a") as f:
        f.write(json.dumps({"step": n, "pid": os.getpid()}) + "\n")
    if os.environ.get("KILL_AT") == str(n):
        os._exit(9)
    return f"step {n} ok"


async def run(thread: str, resume: bool) -> str:
    from deepagents import create_deep_agent
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    async with AsyncPostgresSaver.from_conn_string(os.environ["POSTGRES_URI"]) as saver:
        await saver.setup()
        agent = create_deep_agent(Stateless(reply=lead), [], checkpointer=saver, subagents=[{
            "name": "researcher", "description": "researches one IP", "system_prompt": "research",
            "model": Stateless(reply=researcher), "tools": [step]}])
        config = {"configurable": {"thread_id": thread}}
        out = await agent.ainvoke(None if resume else {"messages": [{"role": "user", "content": "go"}]}, config,
                                  durability="sync")
        return out["messages"][-1].text


def main() -> None:
    thread, log = f"probe-{uuid.uuid4().hex[:8]}", Path(tempfile.mkdtemp()) / "probe.log"
    env = {**os.environ, "PROBE_LOG": str(log)}
    first = subprocess.run([sys.executable, __file__, "--child", thread], env={**env, "KILL_AT": "2"})
    assert first.returncode == 9, f"the first run should die inside step 2, got exit {first.returncode}"
    second = subprocess.run([sys.executable, __file__, "--child", thread, "--resume"], env=env,
                            capture_output=True, text=True)
    assert second.returncode == 0, second.stderr[-2000:]
    steps = [json.loads(x)["step"] for x in log.read_text().splitlines()]
    print(f"thread {thread}: steps run {steps}; resumed answer: {second.stdout.strip()!r}")
    # observed: [1, 2, 1, 2] means the researcher started over; [1, 2, 2] means it resumed from its own checkpoint
    print("researcher " + ("RESUMED from its own checkpoint" if steps == [1, 2, 2] else
                           "STARTED OVER (the task call reran whole)" if steps == [1, 2, 1, 2] else f"? {steps}"))
    # pinned 2026-12-29 (deepagents 0.7.55, langgraph 1.3.6), 3 of 3 runs: the researcher resumes from its own
    # checkpoint and only the tool call it died inside runs again. A version that changes this fails here
    assert steps == [1, 2, 2], steps
    assert second.stdout.strip().endswith("report: done")


if __name__ == "__main__":
    if "--child" in sys.argv:
        print(asyncio.run(run(sys.argv[2], "--resume" in sys.argv)))
    else:
        main()
