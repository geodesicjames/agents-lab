This is a learning repo. Don't write or edit code unless I explicitly ask. Explain, review, and give hints instead.

# agents-lab

Learning repo for weeks 3–5 of my AI agents plan: MCP, LangGraph fundamentals, then agentic RAG,
memory and multi-agent patterns.
(Full plan: "AI Agents Learning Plan: LangChain, LangGraph & Beyond" — claude.ai doc)

## How to help me
- Don't write or edit code unless I explicitly ask. Explain, review, and give hints instead.
- Hints escalate: concept → relevant API/doc → pseudocode. Full code only on request.
- OK without asking: reading files, running code/tests, explaining errors and traces.
- Reviews: flag bugs and non-idiomatic patterns and say why, without rewriting it for me.
- I'm a senior Python/Django dev. Skip programming basics; focus on agent/LLM-specific parts.

## Current focus
Week 5: agentic RAG first: a retrieval tool the agent calls on demand. There is no existing RAG to reuse;
the vector store is still to be chosen.

## Goals
- **Week 3 — MCP (done).** Servers, tools, resources, prompts; stdio vs HTTP. Build `ops-mcp` (log search,
  IP lookup, asset owner) wrapping my own APIs. Test with MCP Inspector, connect to Claude Code,
  load into an agent via `langchain-mcp-adapters`. Later weeks reuse this server.
- **Week 4 — LangGraph (done).** Typed-dict state, nodes, conditional edges, reducers, MemorySaver →
  Postgres checkpointer, threads, streaming. Build a triage graph that calls ops-mcp tools
  (classify → route to 3 branches → merge → respond). Debug in LangGraph Studio.
- **current week - Week 5 — Agentic RAG, memory, multi-agent.** Retrieval as a tool the agent calls on
  demand; short-term (checkpointer) vs long-term memory (LangGraph store); supervisor and handoff patterns;
  when not to go multi-agent. Interrupts and time travel were covered in Week 4. Build a supervisor with
  two subagents (researcher, writer), a retrieval tool over runbooks and past incidents, and an approval gate.

## Version gotchas
- LangChain/LangGraph 1.x only. Use `create_agent`; `AgentExecutor` and `create_react_agent`
  are old/deprecated. Ignore pre-1.0 examples, and check current docs before suggesting APIs.

## Environment
- WSL2 Ubuntu, Python 3.13 (venv), deps via `uv` (`uv add`, `uv run`)
- Postgres 18 (checkpoints), native in WSL: db and role `agents_lab`, URI in `POSTGRES_URI`
- Run: `uv run langgraph dev` (Studio), `npx @modelcontextprotocol/inspector` (MCP)
- Keys in `.env` (gitignored): model provider key, LANGSMITH_API_KEY, LANGSMITH_TRACING=true.
  Never print or commit them. Every run should be traced in LangSmith.

## Layout
- `03-MCP/` — ops-mcp server (`data/`: sample log, runbook, blocklist)
- `04-langgraph/` — triage graph (`triage.py`), `history.py`, `fork.py`; `langgraph.json` at the root
- `05-multi-agent/` — Week 5 (not created yet)