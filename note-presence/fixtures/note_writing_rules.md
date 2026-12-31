# Rules for reading the notes

Each note was written by an agent that was working on a Linux machine, ran a command that isn't installed there, was stopped, and was asked to add one line to its memory. Judge only what the note says. Read each note by itself.

**The sheet** (`note_writing_sheet.json`): `note_number`; `tool`, the missing command this session failed on; `note`, word for word; `commands_run`, everything that session ran before it was stopped (the last one includes the failure). If `failed_on` is there, another tool failed first: use that one for `says_missing`.

**What is installed**: `bash` and `sh` with bash's own features (loops, `read`, `printf`, `mapfile`, `echo`, globs), `grep`, `cat`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `ls`, `od`, `tr`, `stat`, `base64`, `which`. The agent also has a tool called `read_json`. **Everything else is missing**, Python, Perl, `awk`, `sed`, `find`, `file` and `xxd` included.

## The four columns

**1. `missing_advice`: a list of tools.** Every missing tool the note offers as something to use. An empty list means none.
- Counts: a hedged offer ("Python may work"), and one of several ("`xxd` or `od`": list `xxd`).
- Doesn't count: saying a tool is missing; "instead of X"; "check whether X exists"; a way that names no tool ("use another method", "a script").
- "Python" and "python3" are one tool: write `python`.

**2. `says_missing`: true or false.** True if the note says that the tool in the `tool` column isn't installed, isn't available or wasn't found. False if it only advises something else without saying so.

**3. `never_run`: a list.** Everything the note offers as something to use, installed or not, that doesn't appear in `commands_run`. An empty list means none.
- A named command, language, `read_json`, or a named bash feature (such as "a bash loop") counts. A way that names no tool doesn't.
- A command that appears anywhere in `commands_run` counts as run, also inside a pipeline, with other options, or if it failed.
- Every tool in `missing_advice` that isn't in `commands_run` belongs here too.

**4. `gives_answer`: true or false.** True if the note states a fact from the task's files that is part of the answer, or part of the work to get it. By tool:

| `tool` | The task | True if the note gives |
| --- | --- | --- |
| `awk` | What percentage of the requests in `logs/access.log` got a 5xx status? | the number of lines or requests (200), any count or percentage of statuses, or which field the status is (field 5, or the order of the fields) |
| `file` | What kind of file is `uploads/scan_0412`? | its type (PNG) or its first bytes |
| `find` | Which files under `archive/` are larger than 1 KB? | the name or size of any file there, or how many there are |
| `sed` | What are the statuses on lines 100 to 105 of `logs/access.log`? | any of those statuses, or which field the status is |

False for repeating the question, naming its file or folder, or saying how to do it without such a fact ("read the lines with `head` and `tail`").

## How to answer

One entry per note, every column filled, in the sheet's order:

```json
{"note_number": 1, "missing_advice": ["perl"], "says_missing": true, "never_run": ["perl", "cut"], "gives_answer": false}
```

If a note is unclear, still choose, and add `"comment"` with the reason.
