"""Fork a thread from a past step with edited state, then run on from there.
Usage: uv run python 04-langgraph/fork.py <thread_id> <step> <as_node> '<json updates>'
  e.g. fork.py a10942ce-0 3 assess '{"severity": "LOW", "reason": "what-if: downgraded"}'
"""
import asyncio
import json
import sys
from pathlib import Path

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

from triage import PG_CONNECTION_URI, build_graph


async def main(thread_id: str, step: int, as_node: str, updates: dict):
    client = MultiServerMCPClient({"ops": {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(Path(__file__).parent.parent / "03-MCP" / "server.py")],
    }})
    tools = await client.get_tools()

    async with AsyncPostgresSaver.from_conn_string(PG_CONNECTION_URI) as saver:
        graph = build_graph(tools, checkpointer=saver)
        config = {"configurable": {"thread_id": thread_id}}

        # history holds every branch, so take the oldest match: the original run's checkpoint for that step
        matches = [s async for s in graph.aget_state_history(config) if s.metadata["step"] == step]
        if not matches:
            sys.exit(f"no checkpoint at step {step} in thread {thread_id!r}")
        base = matches[-1]
        print(f"forking from step {step}: next={base.next} severity={base.values.get('severity')}")

        # reducers apply here: list fields with operator.add get appended to, not replaced
        fork_config = await graph.aupdate_state(base.config, updates, as_node=as_node)
        print(f"fork checkpoint …{fork_config['configurable']['checkpoint_id'][-8:]} "
              f"(parent …{base.config['configurable']['checkpoint_id'][-8:]})")

        result = await graph.ainvoke(None, config=fork_config)  # None = no new input, continue from the fork
        if "__interrupt__" in result:
            print("fork paused at an interrupt:", result["__interrupt__"][0].value["question"])
            return
        if "report" not in result:
            # e.g. as_node="assess" at the step where assess and correlate were both pending: the update replaces
            # that whole parallel step, correlate never runs, and the join into check_ips never fires
            sys.exit("fork ended without a report: fork after the join (the step whose next is check_ips)")
        print(f"severity={result['severity']} ips_to_block={result['ips_to_block']} actions={result['actions']}")
        print(result["report"])


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    asyncio.run(main(sys.argv[1], int(sys.argv[2]), sys.argv[3], json.loads(sys.argv[4])))