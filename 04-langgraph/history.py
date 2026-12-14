"""Inspect a thread's checkpoint history. Usage: uv run python 04-langgraph/history.py <thread_id>"""
import asyncio
import sys
from pathlib import Path

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

from triage import PG_CONNECTION_URI, build_graph


async def main(thread_id: str):
    # build_web_agent looks tools up by name at build time, so real MCP tools are needed even to read history
    client = MultiServerMCPClient({"ops": {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(Path(__file__).parent.parent / "03-MCP" / "server.py")],
    }})
    tools = await client.get_tools()

    async with AsyncPostgresSaver.from_conn_string(PG_CONNECTION_URI) as saver:
        graph = build_graph(tools, checkpointer=saver)
        config = {"configurable": {"thread_id": thread_id}}

        history = [snap async for snap in graph.aget_state_history(config)]
        if not history:
            sys.exit(f"no checkpoints for thread {thread_id!r}")

        for snap in reversed(history):  # newest-first by default; flip to read in execution order
            v = snap.values
            interrupts = [i.value["question"] for t in snap.tasks for i in t.interrupts]
            print(
                f"step {snap.metadata['step']:>2} {snap.metadata['source']:<5} "
                f"next={snap.next or '(done)'} findings={len(v.get('findings', []))} "
                f"severity={v.get('severity', '-')} id=…{snap.config['configurable']['checkpoint_id'][-8:]}"
                + (f"  INTERRUPT: {interrupts}" if interrupts else "")
            )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: history.py <thread_id>")
    asyncio.run(main(sys.argv[1]))