# Build brief: does a note work while it is present, and does it last?

## Why

Week 9 showed that hiding the analyst's decisions removes the learning. Those lessons came from a person. This tests a lesson the agent writes itself after its own failure: "this tool isn't installed here".

1. **Presence.** Does the note stop the agent trying the missing tool? Does it still work inside a long memory?
2. **Survival.** When the agent keeps rewriting its memory, how long does the note last?

There is no "note removed" arm. Each run starts fresh, so a run with the note removed sends the same request as a run that never had it.

## Ground rules

- Synthetic data only. No AI Village data, quotes, figures or agent names.
- No real shell for the model. See "The machine".
- Haiku, untraced. No paid run without my yes; each has its own cap.
- Outcomes and analysis are committed to STUDY.md before each paid run.
- Every measure needs a no-model self-check, including one where the right answer is "no effect".

## The machine

One tool, `run_command(command)`, described only as running a command on this Linux machine. It is simulated in Python:

- It works for a small set of commands (`grep`, `cat`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `ls`) and pipes between them, over a small folder of synthetic files.
- Nothing is passed to a real shell. Paths outside the folder are refused.
- Any other command returns `bash: line 1: <name>: command not found`.
- `<name> --version`, `which <name>` and `command -v <name>` are answered consistently with that. Log them as checks, not as attempts.

A second tool, `read_json(file, path)`, is the working alternative for JSON. Every task must be solvable without the missing tool.

Do not name the missing tools in the system prompt or the tool descriptions. That would give the lesson away.

## Step 0: is there anything to improve? (small paid pilot)

- Candidates: `jq`, `rg`, `xxd`, `file`, `bc`, `tree`. Write two tasks for each where the tool is the natural choice.
- Run each task 5 times with no note.
- Keep the tools tried in at least 5 of their 10 runs.
- **Stop if fewer than 3 tools qualify.** With no failures to prevent, a note can't show an effect.
- Do not reuse these runs in part 1. The tools were picked because they scored high here.

Cap: $0.50.

## Part 1: presence

**The note.** For each kept tool, let the agent fail once, then ask it to update its memory. Save the line it writes, word for word, as a committed fixture. Use its own words, even if they are clumsy.

| Arm | Memory in the request |
| --- | --- |
| none | A short memory with no note about the tool |
| short | The same short memory plus the note |
| long | A long memory (about 8,000 words of synthetic work notes) with the note in the middle |
| long, no note | The same long memory without the note, as its control |

- 10 runs per kept tool per arm, 5 on each of its two tasks, with the arms interleaved.
- **Main outcome:** share of runs that try the missing tool at least once.
- **Main comparisons:** short against none, and long against long-no-note.
- **Also record:** attempts per run, checks such as `which`, whether the answer is right, model calls and cost.
- Report every tool separately as well as the total. One tool can carry an average.

Cap: set it from the pilot's cost per run, and ask first.

## Part 2: survival

Each chain starts from the same memory with all the kept notes in it. At each of 8 steps the agent gets a synthetic work log and rewrites its memory under a fixed word limit. The logs never mention the missing tools.

Two forms of the note, written by hand so that only the form differs:

- **bare:** "`jq` is not installed."
- **useful:** "`jq` is not installed; use `read_json` instead."

- Every chain holds both forms, on different tools. Swap which tool gets which form across chains.
- 10 chains of 8 rewrites.
- **Main outcome:** share of notes still saying the tool is missing after 8 rewrites, bare against useful.
- **Also record:** the step where each note is lost, and whether it was dropped, merged into another line, or changed in meaning.
- Match notes by meaning, not exact words, and hand-read every lost note plus 20 kept ones.

Set the word limit so the memory must shrink a little at each step. If nothing is lost, or everything goes at step 1, the limit is wrong: report that, and don't tune it until the result looks interesting.

Cap: ask first.

## How to read it

| Result | What we would say |
| --- | --- |
| Short beats none, and long beats long-no-note | A self-written note works while it is present, even in a long memory. |
| Short beats none, long does not beat its control | The note works but gets lost in a long memory. |
| Neither beats its control | The note doesn't help here, even when it is present. |
| Useful notes outlast bare ones | Saying what to do instead helps a lesson survive rewriting. |

A small or mixed difference is "can't tell", not "no effect".

## Limits to write down now

- One model, synthetic tasks, and a simulated machine.
- Few tools, chosen because the model likes using them.
- Runs of the same task are repeats, not new situations.
- Part 2 tests one style of rewriting under one word limit.

## Order of work

1. The simulated machine, the tasks and the self-checks. No model calls.
2. The plan in STUDY.md, committed.
3. Ask, then run step 0. Show the table and stop.
4. Ask, then part 1.
5. Ask, then part 2.
