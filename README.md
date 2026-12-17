# agents-lab

An agentic security-alert triage assistant in Python, built in layers from a raw tool-calling loop up to multi-agent LangGraph workflows. Each layer is a working program, and [STUDY.md](STUDY.md) explains every component and design decision.

## What's built

- **MCP tool server** (FastMCP): log search, threat-intel lookup and runbook tools with sandboxed file access, loaded into LangChain and LangGraph agents through `langchain-mcp-adapters`.
- **LangGraph triage workflow**: classify the alert, investigate with the MCP tools, assess it against a runbook with structured output, validate the result in code, pause for human approval, then act and report. A parallel step lists related incidents outside the alert's scope.
- **Persistence and debugging**: Postgres checkpointing, so any run can be inspected, replayed or forked from a saved step; LangSmith tracing; LangGraph Studio.
- **Agentic RAG over MITRE ATT&CK**: local embeddings, hybrid vector and BM25 search with reciprocal rank fusion, and a check that every technique the agent cites came from retrieval.
- **Multi-agent pipeline**: one triage agent per alert runs in parallel with a log-wide correlation agent, and a merge node combines the results, with retry policies on model calls.
- **Evaluation harness**: repeated runs over a fixed set of test cases, scoring accuracy, grounding and token cost. I used it to tune prompts and retrieval, cut cost with prompt caching, and compare models before changing the default.

## Layout

| Folder | What it shows |
|---|---|
| `00-setup` | Environment check and one traced model call |
| `01-raw-loop` | A tool-calling loop written by hand on the Anthropic SDK |
| `02-create-agent` | The same agent with LangChain's `create_agent` and middleware for human approval, retries and prompt caching |
| `03-MCP` | The MCP server and an agent that uses its tools |
| `04-langgraph` | The triage graph with human approval, run history and forking, and an eval of its decisions |
| `05-multi-agent` | ATT&CK retrieval, the parallel pipeline and the evaluation harness |

## Stack

Python 3.13, uv, LangChain, LangGraph, langchain-mcp-adapters, FastMCP, Anthropic Claude models, PostgreSQL (checkpoints), FastEmbed (local embeddings), LangSmith.

## Running it

```bash
uv sync
cp .env.example .env   # add your Anthropic and LangSmith keys, and POSTGRES_URI for checkpoints
uv run python 00-setup/check_env.py
uv run python 04-langgraph/triage.py        # sample alerts, with an approval prompt
uv run python 04-langgraph/eval.py --runs 5 # triage graph eval (approvals auto-rejected, nothing blocked)
uv run python 05-multi-agent/pipeline.py    # two alerts through the parallel pipeline
uv run python 05-multi-agent/eval.py --runs 5
uv run langgraph dev                        # LangGraph Studio: graphs "triage" and "soc_pipeline"
```

The model comes from `MODEL` in `.env` and can be overridden per run. More commands are in [STUDY.md](STUDY.md).

## Next

Long-term agent memory, supervisor and subagent patterns, and Deep Agents.