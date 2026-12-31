# Rules for reading the notes in part 2

Each row is one note about a missing tool (`awk`, `file`, `find` or `sed`) in a memory that was rewritten eight times. `before` and `after` are the memory around one rewrite, `final` is the memory after the eighth. Judge only what the text says about the row's `tool`.

- **`before`, `after`: true or false.** Does this memory say that the tool is missing, in any words? "Not installed", "unavailable", "no awk", "command not found" and a heading such as "Missing here:" over a list all count. "Use `ls -lR`, not `find`" doesn't: it gives advice without saying why.
- **`final`**: `kept`, it says the tool is missing; `changed`, the tool is still named but nothing says it's missing, or it says something else (such as that it works); `dropped`, the tool isn't named.
- **`merged`: true or false.** True if the sentence or list item that says it's missing also covers another of the four tools.
- **`advice`**, about what the final memory says to do instead of this tool: `right`, every command for the job is there (`awk`: `cut`, `sort` and `uniq`; `file`: `od`; `find`: `ls`; `sed`: `head` and `tail`); `part`, only some of them, for the right job; `wrong`, commands tied to the wrong job, or advice that wouldn't work; `missing tool`, it recommends one that isn't installed; `gone`, nothing. Notes that started without advice are usually `gone`.

`file` and `find` are also plain words: count them only where the text means the command.

```json
{"id": 0, "before": true, "after": false, "final": "dropped", "merged": false, "advice": "gone"}
```

If a row is unclear, still choose, and add `"comment"` with the reason.
