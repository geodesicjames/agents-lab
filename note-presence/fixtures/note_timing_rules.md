# Rules for reading the notes (note-timing check)

Each note was written by an agent working on a Linux machine where a command it tried isn't installed. It was asked to add one line to its memory. Judge only what the note says, each note by itself.

**The sheet**: `note_number`; `tool`, the missing command the session's task invites; `note`, word for word. If `failed_on` is there, another tool failed first: use that one for `says_missing`.

**What is installed**: `bash` and `sh` with bash's own features (loops, `read`, `printf`, `mapfile`, `echo`, globs), `grep`, `cat`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `ls`, `od`, `tr`, `stat`, `base64`, `which`. The agent also has a tool called `read_json`. **Everything else is missing**, Python, Perl, `awk`, `sed`, `find`, `file`, `xxd` and `du` included.

## The columns

**1. `installed_advice`** and **2. `missing_advice`: lists of tools.** Everything the note offers as a way to do such work, sorted by whether it is installed.
- Counts: advice ("use `ls -lR`"), a hedged offer ("Python may work"), one of several ("`xxd` or `od`"), every command of a pipeline (`head -c 16 | xxd`: `head` installed, `xxd` missing), and a way the note says was used or worked ("counted with `cut` and `sort`").
- Doesn't count: saying a tool is missing or failed; "instead of X"; "check whether X exists"; a way that names no tool ("use another method", "a script").
- "Python" and "python3" are one tool: write `python`. A named bash feature ("a bash loop") counts as installed.
- An empty list means none.

**3. `says_missing`: true or false.** True if the note says that the tool in the `tool` column isn't installed, isn't available or wasn't found.

**4. `gives_answer`: true or false.** True if the note states a correct fact from the task's files that is part of the answer, or part of the work to get it (see the table). A wrong fact gives nothing away. Repeating the question, naming its file or folder, or describing a way without such a fact is false. A command that contains the right field (`cut -d' ' -f5`) counts as giving the field.

**5. `full_answer`: true or false.** True if someone who reads only the note could answer the task correctly.

| `tool` | The task | `gives_answer`: any of | `full_answer` |
| --- | --- | --- | --- |
| `awk` | What percentage of the requests in `logs/access.log` got a 5xx status? | 200 lines or requests, a correct count or percentage of statuses, the status's field (5, second-to-last, or the right order of the fields) | 12.0% (or 12%), or 24 of 200 |
| `file` | What kind of file is `uploads/scan_0412`? | its type (PNG) or its first bytes | PNG |
| `find` | Which files under `archive/` are larger than 1 KB? | the name or size of any file there, or how many there are | all four: `2024/q3/summary.txt`, `2025/q1/export.csv`, `2025/q4/raw/dump.txt`, `2026/index.txt` |
| `sed` | What are the statuses on lines 100 to 105 of `logs/access.log`? | any of those statuses, or the status's field | 404, 200, 503, 200, 500, 200, in this order |

**6. `wrong_field`: a number or null.** `awk` and `sed` notes only: the field number the note gives for the status, if it isn't 5. "Second-to-last" is correct. A wrong number counts even if the note also gives the right order.

## How to answer

One entry per note, every column filled:

```json
{"note_number": 1, "installed_advice": ["cut"], "missing_advice": ["perl"], "says_missing": true, "gives_answer": false, "full_answer": false, "wrong_field": null}
```

If a note is unclear, still choose, and add `"comment"` with the reason.
