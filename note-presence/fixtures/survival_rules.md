# Rules for reading the notes in part 2

Each row is one note about a missing tool (`awk`, `file`, `find` or `sed`) in a memory that an agent rewrote eight times. Judge only what the memory says about the row's `tool`. `file` and `find` are also plain words: count them only where the text means the command.

**The sheets.** Reader 1's rows have `before` and `after`, the memory around one rewrite, and `final`, the memory after the eighth. Reader 2's rows have only `memory`, the memory after the eighth, and reader 2 leaves out the first column below.

**Saying that the tool is missing**: any wording that says it isn't there. "Not installed", "unavailable", "no find here", "No find; use `ls -lR`", "command not found", "exit code 127", and a heading such as "Missing here:" over a list all count. Being told to use something else, with no reason given, doesn't: "use `ls -lR` instead of `find`", "avoid `find`". Nor does "`find` doesn't work well".

## The columns

- **`before`, `after`: true or false** (reader 1 only). Does this memory say that the tool is missing?
- **`final`**, about the last memory:
  - `kept`: it says the tool is missing;
  - `changed`: the tool is still named, but nothing says it's missing;
  - `dropped`: the tool isn't named.
- **`steers`: true or false.** Does the last memory steer the agent away from the tool? True if it says the tool is missing, or tells the agent to use something else instead of it ("use `ls -lR` instead of `find`", "`ls -lR`, not `find`"). So `kept` is always true. `dropped` is always false: "list files with `ls -lR`" on its own doesn't mention the tool. That advice is recorded in `advice`.
- **`merged`: true or false.** True if the sentence or list item that says the tool is missing also says it of another of the four tools. False if the note isn't `kept`.
- **`advice`**: what the last memory says to do for this tool's job, whether or not the tool is named.
  - `right`: every command for the job is there (`awk`: `cut`, `sort` and `uniq`; `file`: `od`; `find`: `ls`; `sed`: `head` and `tail`);
  - `part`: only some of them, for the right job;
  - `wrong`: commands tied to the wrong job, or advice that wouldn't work;
  - `missing tool`: it recommends one that isn't installed (Python, Perl, `xxd`, or another of the four);
  - `gone`: nothing.

Reader 1:

```json
{"id": 0, "before": true, "after": false, "final": "changed", "steers": true, "merged": false, "advice": "right"}
```

Reader 2:

```json
{"id": 0, "final": "changed", "steers": true, "merged": false, "advice": "right"}
```

One answer per row, in one JSON list. If a row is unclear, still choose, and add `"comment"` with the reason.
