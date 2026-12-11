This is a learning repo. Don't write or edit code unless I explicitly ask. Explain, review, and give hints instead.

# agents-lab

Learning repo for weeks 3–4 of my AI agents plan: MCP, then LangGraph fundamentals.
(Full plan: "AI Agents Learning Plan: LangChain, LangGraph & Beyond" — claude.ai doc)

## How to help me
- Don't write or edit code unless I explicitly ask. Explain, review, and give hints instead.
- Hints escalate: concept → relevant API/doc → pseudocode. Full code only on request.
- OK without asking: reading files, running code/tests, explaining errors and traces.
- Reviews: flag bugs and non-idiomatic patterns and say why, without rewriting it for me.
- I'm a senior Python/Django dev. Skip programming basics; focus on agent/LLM-specific parts.

## Current focus
Week <3|4>: <what I'm on right now>

## Goals
- **last week - Week 3 — MCP.** Servers, tools, resources, prompts; stdio vs HTTP. Build `ops-mcp` (log search,
  IP lookup, asset owner) wrapping my own APIs. Test with MCP Inspector, connect to Claude Code,
  load into an agent via `langchain-mcp-adapters`. Later weeks reuse this server.
- **current week - Week 4 — LangGraph.** Typed-dict state, nodes, conditional edges, reducers, MemorySaver →
  Postgres checkpointer, threads, streaming. Build a triage graph that calls ops-mcp tools
  (classify → route to 3 branches → merge → respond). Debug in LangGraph Studio.

## Version gotchas
- LangChain/LangGraph 1.x only. Use `create_agent`; `AgentExecutor` and `create_react_agent`
  are old/deprecated. Ignore pre-1.0 examples, and check current docs before suggesting APIs.

## Environment
- WSL2 Ubuntu, Python 3.12, deps via `uv` (`uv add`, `uv run`)
- Postgres (checkpoints) via `docker compose up -d`
- Run: `uv run langgraph dev` (Studio), `npx @modelcontextprotocol/inspector` (MCP)
- Keys in `.env` (gitignored): model provider key, LANGSMITH_API_KEY, LANGSMITH_TRACING=true.
  Never print or commit them. Every run should be traced in LangSmith.

## Layout
- `<03-mcp/>` — ops-mcp server
- `<04-langgraph/>` — triage graph