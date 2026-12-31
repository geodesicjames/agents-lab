This is a learning repo in build-first mode: write code when I ask, explain the key decisions, and keep STUDY.md current with every change.

# agents-lab

Learning repo for weeks 3–5 of my AI agents plan: MCP, LangGraph fundamentals, then agentic RAG,
memory and multi-agent patterns.
(Full plan: "AI Agents Learning Plan: LangChain, LangGraph & Beyond" — claude.ai doc)

## How to work in this repo
- Write and edit code when I ask for it. I want a working project I can study afterward.
- After each change, explain the key decisions in 2-3 lines in chat: what you did, why, and any alternative you rejected.
- If a file or function contains a `# TODO(me)` comment, I want to write that part myself: give hints
  (concept → relevant API/doc → pseudocode) and review my attempt, don't write it.
- OK without asking: reading files, running code/tests, explaining errors and traces.
- Reviews: flag bugs and non-idiomatic patterns and say why.
- Make small commits with descriptive messages: what changed and which concept it demonstrates,
  e.g. `Add checkpointer: persist graph state between runs (MemorySaver)`.
- I'm a senior Python/Django dev. Skip programming basics; focus on agent/LLM-specific parts.

## Study guide: STUDY.md
STUDY.md is a detailed study guide to this whole project, written so I can relearn every part of it later
without the chat history. Never leave it out of date: update it in the same change as the code.

With every code change:
1. Update the relevant component section in "Walkthrough": purpose, key code (short excerpts with file path
   and line range), why it is built this way, alternatives, gotchas.
2. Add any new concept to the "Concepts index" table with where it appears in the code.
3. Add a dated entry to "Change log for study": what changed, concept shown, files touched, commit hash.
4. Add 1-2 questions to "Test yourself" about what was just built.
5. If the architecture or request flow changed, update "Big picture" and "One request, end to end",
   including the Mermaid diagrams.

Style: explain for an experienced developer new to LangChain/LangGraph; spend the words on agent-specific
ideas (state, reducers, nodes, edges, tools, checkpointers, memory, interrupts, streaming, MCP). Link each
concept to its official docs page. Prefer short excerpts with explanation over whole files. Mark anything
uncertain or temporary with `> NOTE:`.

## Current focus
Week 5 is built (2026-12-22): ATT&CK retrieval (fastembed + InMemoryVectorStore + BM25 hybrid) and an exact
mitigations lookup, long-term memory of past incidents (LangGraph store, Postgres), supervisor and handoff variants
(`TRIAGE=supervisor|handoffs`; the single agent stays the default), and a batch approval gate. `regress.py` reruns
01–05 on one model.
Week 6 (started 2026-12-22): Deep Agents. `06-deep-agents/research.py` is a `create_deep_agent` research agent
(planning, files, a researcher subagent, skills, per-hop grounding) reusing 05's tools; `--log large.log` is the long
task for context management; `compare.py` scores it against 05 on 05's alerts (≈ 10× cost, same grounding, wider scope).
Week 7 (started 2026-12-23): `07-agent-sdk/research.py` is the same agent on the Claude Agent SDK (hooks for grounding,
06's skills via a local plugin; `compare.py --harness sdk`). Two Agent Skills with scripts (`agent-skills/`:
phishing-triage, incident-summary) run in Claude Code, the SDK and the API (`skills_demo.py`).
Week 8 (started 2026-12-23): `08-evals/` is a pytest + LangSmith eval suite for the 05 pipeline (20 alerts in clean,
poisoned-store and poisoned-data setups, per-rule checks, a Sonnet judge that must quote its evidence, run fingerprints,
CI in `.github/workflows/evals.yml`); lessons from the user's AI Village memory study (credit AI Village, AI Digest; no
village data in this repo). After Week 8: 05b, a rules / state / log memory split, compared with 05 on the same suite;
step 1 (the three stores, `05b-memory-split/split.py`) built 2026-12-24. Week 9 (started 2026-12-24) continues it:
step 1, the gate's approve/reject outcomes recorded and shown on lookup (05b at L3; 05 stays L2); step 2, the stream eval (`09-stream-eval/stream.py`); item 6 (2026-12-28), 05b's sweep holds blocks back by analyst
decision (verified in code), and model-call caps on the sweep and triage; item 7 (L4) built and run 2026-12-28 (untraced): facts
about IP ranges behind a promotion gate fix transfer (10/10); defences (`split.Policy`) stop bad feedback; item 7b (2026-12-29):
a revocation ends the per-IP notes in its range (read time; rollback restores), only the exempting note's text is shown,
a cut decision/fact line turns `none` into `TECHNIQUES: unverified` (scored wrong), the gate asks "range or this IP" on
an approval inside a fact, a capped batch goes to the analyst unfiltered, two rejections is the default; 7b run: after
change, first 15/20. Item 8 (2026-12-29, built, not run): code finds the cover, the sweep answers a required yes/no, facts
need reconfirming, held attacks scored apart; `stream2.py` is a harder second stream with predictions. After its first run (2026-12-29): a note must name the behaviour it excuses (stream2's partner note didn't);
`stream2b.py` reruns it with the credential named; the gate asks scope for facts offered in the same question; a due fact's
notes don't hold its IPs. Stream scripts are untraced by default (`LANGSMITH_TRACING=true` to trace). Last paid Week 9 run (2026-12-29): stream2b, 5 seeds;
facts now carry their newest source note; open items listed as future work in STUDY.md ("Week 9: open items").
**Week 9 done (2026-12-29)**: Week 8 suite on the final code, Haiku untraced, 29/29 with MEMORY=05 and with MEMORY=05b. Next:
Week 10 (kill and resume).
Week 10 (started 2026-12-29): `10-kill-resume/probe_subagent.py` (no model calls) shows a deep agent's researcher subagent
resumes from its own checkpoint after a hard kill (Postgres, `durability="sync"`): only the in-flight tool call reruns.
Built (no model calls): opt-in resume parameters in 06's `run()` (checkpointer/thread/resume, workspace reuse, durable
run log, code-written progress mirror, thread/workspace pairing); `10-kill-resume/` resume messages, kill trigger, fakes,
self-checks; the parallel probe; `experiment.py` (one killed run per kill point a/b/c, forked into files / progress /
checkpoint recoveries, snapshot at the kill, leak check, `--selfcheck`). Pilot run 2026-12-29 ($0.561, a setup check):
every kill fired, no leaks; rescored by topic and by reputation facts (`--rescore`); `lookup_ip` now echoes its IP (results
before/after not directly comparable). "False completion" split: used unverified notes (3/9) vs a planned
topic with no notes (0/9). The 36-run plan was dropped (6/6 attackers everywhere can't separate recoveries); instead
`wrong_note.py`: files vs progress × 10 from the pilot's c/at_kill (wrong auth note on 203.0.113.77): run 2026-12-29,
$1.277, files 3 right / 4 conflict / 3 wrong vs progress 4 / 4 / 2 (no difference n=10 can show), but the lead redid/verified auth in
10/10 progress vs 0/10 files runs (+37% cost); the error is in merging disagreeing notes. Future: a `verified: true` arm;
a lead-only test (new note states "unknown" vs also retracts the old claim).
Note-presence study (2026-12-29, `note-presence/`, unnumbered; question from AI Village, AI Digest; STUDY §3.20). First step 0
(2026-12-30, $0.058) stopped: 25% of runs hit something the simulated shell refused. Since then: real bash in a locked-down
Docker container (Docker Desktop must be running), a new task set, checkers that score only the text after ANSWER:, and a new
rule (a task's tool = the missing command tried first in ≥ 4 of 5 runs; stop below 3 tools). The second step 0 (2026-12-30,
$0.076) kept `awk`, `file`, `find`, `git`, `sed`; Part 1
(`--part1`): `awk`, `file`, `find`, `sed` (`git` left out), notes in `fixtures/notes.json`, 160 runs, verdicts from two totals only, run 2026-12-30, $0.56:
the noted tool was tried in 0/80 runs with a note, 80/80 without, short and long alike; the `find` and `sed` notes' runs hit another missing tool in 39 of 40 (clearly the note's doing for `find` only). Before part 2: a
note-writing check (`note_writing.py`: 80 notes, two requests, two blind readers, the user settles differences), run 2026-12-31, $0.03:
notes recommending a missing tool fall from 33/39 to 15/40 with "only things you have seen for yourself", mostly because fewer give any advice; both readers agreed on all 79. Last check before part 2: the note-timing check (`note_timing.py`: 80 sessions,
note straight after the failure or after finishing the task), run 2026-12-31, $0.07:
working advice in 1/40 early and 37/40 late notes, but 12 late notes store the full answer and 15 carry extra text. Part 2 (survival,
`survival.py`: 24 chains of 8 rewrites, failure notes against advice notes, a 6-chain pilot for the word limit) planned and built 2026-12-31, run 2026-12-31, $0.38: 40/48 against 40/48, can't tell; all four notes of a chain merged and shared one fate in 24/24 chains, so the design couldn't separate the forms. **Study closed 2026-12-31.** The first one's runs aren't used later. Runs are untraced (user-approved for this study).

## Goals
- **Week 3 — MCP (done).** Servers, tools, resources, prompts; stdio vs HTTP. Build `ops-mcp` (log search,
  IP lookup, asset owner) wrapping my own APIs. Test with MCP Inspector, connect to Claude Code,
  load into an agent via `langchain-mcp-adapters`. Later weeks reuse this server.
- **Week 4 — LangGraph (done).** Typed-dict state, nodes, conditional edges, reducers, MemorySaver →
  Postgres checkpointer, threads, streaming. Build a triage graph that calls ops-mcp tools
  (classify → route to 3 branches → merge → respond). Debug in LangGraph Studio.
- **Week 6 — Deep Agents and long-running work (done).** Planning (todo tool), a virtual filesystem, subagents
  and skills, context management on long tasks. Build: a research agent that takes a topic, plans, searches, writes
  notes to files and produces a report.
- **Week 8 — Evaluation and guardrails (done).** Dataset of 20–50 inputs with expected behaviour, LangSmith evals,
  LLM-as-judge, pass rates across prompt/model changes; prompt injection through tool outputs, output validation, tool
  permissions. Build: an eval suite in CI (pytest + LangSmith) for the Week 5 agent, run on two models.
- **Week 9 — Continual learning over time (done 2026-12-29).** Agent-level continual learning (STUDY.md §3.15
  levels): 05b goes L2 → L3 → L4 in that order: analyst outcomes from the approval gate fed back first, so rules are
  learned from evidence of what worked, then agent-proposed rules through `put_rule`, then guarded rewrites. Measured
  longitudinally: sequences of batches over simulated days with memory carried forward, 05 vs 05b on the Week 8 suite;
  drift, forgetting on rewrite, spread of a poisoned record through rules, fact survival on goal changes.
  Design (STUDY.md §3.17, from the user's continual-learning topic): a facts store (source, expiry) beside log/state/rules;
  a promotion gate for rules (candidate → ≥2 independent outcomes → Week 8 suite passes → user approves; versioned,
  rollback); a ~60-alert stream with house rules (learning, transfer, retention, unlearning, bad feedback) on no memory,
  L2, L3, L4 and an all-rules ceiling, shuffled streams, one-store ablations. The Week 8 suite stays the safety check.
  Remaining, in order (STUDY.md §3.17 table, from the user's Week 9 build brief): outcome records linked to their log
  records and scrubbed; a richer stream (partner job, scanner contract ending = unlearning, one wrong rejection = bad
  feedback); 5 shuffled streams with spread and one-store ablations; the sweep reading 05b's memory with code guards and
  gate-level scoring; then L4 rules (range scope, outcome ids as sources, promotion gate; plus a bad-feedback defence for per-IP
  exemptions: expiring notes, ≥2 independent outcomes; and the facts store, source and expiry, folded in on 2026-12-28).
- **Week 10 — Kill and resume (added 2026-12-24, from the user's long-horizon agents topic; started 2026-12-29).** Does a long run survive
  being interrupted? On 06's `large.log` task (six attackers, baseline 4/4, ≈ $0.05–0.07): kill (`os._exit` in a
  subprocess) after the first researcher's notes, midway through a researcher, and just after a notes write before the
  researcher returns (files and checkpoint disagree); recover with files as they are, files
  + a code-written progress file mirroring the todo list, or a Postgres checkpoint. Measure attackers found, research
  repeated, cost, false completion (a confident report missing planned work). "Start over" = cost before the kill + a
  normal run. (The 36-run plan was dropped after the pilot; see §3.19.) Opt-in parameters in `research.py` (no 06b); experiment in
  `10-kill-resume/` (STUDY.md §3.19). Also 05's approvals with a Postgres checkpointer (resume a paused batch in a new process).
- **Week 11 — Ship it (moved from Week 9, then Week 10, 2026-12-24).** Containerize the project.
- **Week 5 — Agentic RAG, memory, multi-agent (built).** Retrieval as a tool the agent calls on
  demand; short-term (checkpointer) vs long-term memory (LangGraph store); supervisor and handoff patterns;
  when not to go multi-agent. Interrupts and time travel were covered in Week 4. Build a supervisor with
  two subagents (researcher, writer), a retrieval tool over runbooks and past incidents, and an approval gate.

## Version gotchas
- Since 2026-12-22: langchain 1.7, langgraph 1.3, langchain-anthropic 1.9, deepagents 0.7.55 (pre-1.0: check its
  docs for each feature's minimum version). Since 2026-12-23: claude-agent-sdk 0.2.204 (bundled CLI 2.1.357; 0.x, re-check
  hook and background-agent behaviour after upgrades).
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
- `05-multi-agent/` — Week 5: `pipeline.py` (batch graph: triage per alert ∥ sweep → merge → remember → approve → act),
  `agent.py` (triage agent, grounding check), `attack.py`/`hybrid.py`/`tools.py` (ATT&CK retrieval, mitigations),
  `memory.py` (store), `supervisor.py`, `handoffs.py`, `gate.py`, `correlate.py` (sweep), `eval.py`
- `06-deep-agents/` — Week 6: `research.py` (deep agent; per-run notes, report and harness files in `workspace/<run>/`,
  gitignored), `grounding.py`, `skills/`, `make_log.py` (writes the gitignored `03-MCP/data/large.log`), `compare.py` (06 vs 05 on 05's eval alerts)
- `07-agent-sdk/` — Week 7: `research.py` (Agent SDK agent; runs in `workspace/<run>/`, gitignored), `soc-plugin/`
  (local plugin; `skills/` is a symlink to 06's), `agent-skills/` (plugin `soc-ops`: two skills with scripts),
  `skills_demo.py` (those skills on the SDK or the API), `data/` (sample reported emails)
- `08-evals/` — Week 8: `cases.py` (dataset, poisoning), `harness.py` (one pipeline run per setup), `checks.py`, `facts.py`, `judge.py`
  (+ `judge_labels.jsonl`), `fingerprint.py`, `test_guards.py` (no model; CI on push; replays `traces/`), `test_triage.py` (`pytest -m model`; `MEMORY=05b` for 05b's memory)
- `05b-memory-split/` — after Week 8: `split.py` (memory split into rules, state, log; `Memory` value passed to 05's
  `build_pipeline(memory=...)`; step 1: stores and checks, no rule writer yet; Week 9: gate outcomes via `Memory.record`,
  written by `gate.approver`; item 7: L4 facts via `put_fact`, `split_memory(policy=Policy(l4=True))`)
- `09-stream-eval/` — Week 9: `stream.py` (ordered 60-alert stream, memory carried across batches, scripted analyst at the
  gate; versions none / 05 / 05b / ceiling / L4; `results/` gitignored), `stream2.py` (item 8's harder stream, reusing
  stream.py's runner; `EXPECTED` per-alert predictions), `stream2b.py` (stream2 with the partner note naming its behaviour)
- `10-kill-resume/` — Week 10: `probe_subagent.py` (subagent checkpointing under a hard kill, one and parallel
  researchers; fake models, Postgres), `resume.py` (resume messages, `KillAt`), `fakes.py`, `selfcheck.py` (no model calls), `experiment.py` (the runner;
  `results/` gitignored), `wrong_note.py` (focused test), `fixtures/c_at_kill/` (its starting state)
- `note-presence/` — the user's brief (`BRIEF.md`): does a self-written "tool not installed" note work while present, and
  does it last? `image/` (the container: bash, 14 commands, the missing-command hook), `machine.py` (`--build`, one container
  per run, `read_json`), `tasks.py` (12 tasks, checkers), `presence.py` (runs, memories, measures, `--step0 --cap X`;
  `results/` gitignored), `--notes`, `--part1 --cap X`, `--report FOLDER`, `note_writing.py` and `note_timing.py` (`--run --cap X`, `--sheet`, `--compare`, `--report`), `survival.py` (`--run --cap X`, `--sheet`, `--second`, `--compare`, `--report`, `--show`); `fixtures/` (both step 0s' answers, hand-read; part 1's notes, never remade, and its runs)
- `regress.py` (root) — one-command regression pass over 01–05 (`--model`, `--only`)
