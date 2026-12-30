"""The simulated Linux machine for the note-presence study (BRIEF.md, "The machine").

Nothing reaches a real shell. `Machine.run_command` parses a command line itself and runs a few commands (SUPPORTED)
over FILES, an in-memory folder of synthetic files mounted at /home/user/work. Pipes, `&&`, `||`, `;`, newlines,
comments, quotes, `< file`, heredocs and `2>/dev/null` / `2>&1` work; writes (`>`) hit a read-only file system; paths
outside the folder are refused. Any other command gets bash's `command not found`, and `which`, `command -v`, `type`,
`hash` and `<name> --version` answer consistently with that. Every simple command is logged: ok, error, not_found or
check (a look at whether a tool exists, not an attempt to use it); a whole line can be unsupported or a syntax_error.

`read_json(file, path)` is the working route for JSON. Tool descriptions and the system prompt never name a missing
tool: that would give the lesson away.

    uv run python note-presence/machine.py --selfcheck
"""
import fnmatch
import json
import random
import re
import sys
import threading
from dataclasses import dataclass, field

ROOT = "/home/user/work"
SUPPORTED = ("grep", "cat", "head", "tail", "wc", "sort", "uniq", "cut", "ls")
CHECKERS = ("which", "command", "type", "hash")  # ask whether a tool exists; logged as checks
CANDIDATES = ("jq", "rg", "xxd", "file", "bc", "tree")  # BRIEF step 0; never named to the model


# ---- the synthetic folder ----

def _files() -> dict[str, bytes]:
    rng = random.Random(20261229)
    f: dict[str, bytes] = {}
    services = {"services": {
        "auth": {"port": 8443, "replicas": 3, "owner": "identity"},
        "billing": {"port": 9120, "replicas": 2, "owner": "payments", "depends_on": ["auth", "ledger"]},
        "ledger": {"port": 9130, "replicas": 2, "owner": "payments"},
        "search": {"port": 9200, "replicas": 4, "owner": "discovery"},
        "notify": {"port": 9310, "replicas": 1, "owner": "platform"}}}
    f["config/services.json"] = json.dumps(services, indent=2).encode()
    statuses = ["shipped", "pending", "refunded", "shipped", "cancelled", "shipped", "pending"]
    orders = [{"id": 5000 + i, "customer": f"c{(i * 7) % 23:03d}", "status": statuses[i % 7],
               "total": round(10 + (i * 13.37) % 190, 2)} for i in range(40)]
    f["data/orders.json"] = json.dumps({"orders": orders}, indent=2).encode()
    f["data/payments.csv"] = ("id,date,amount,currency\n" + "".join(
        f"p{i:03d},2026-12-{1 + i:02d},{a},EUR\n" for i, a in enumerate(
            ["129.99", "42.50", "310.00", "18.75", "64.20", "99.99", "250.40", "7.35", "88.00", "143.10",
             "56.65", "21.07"]))).encode()
    lines = []
    for i in range(200):
        status = 503 if i % 12 == 5 else 500 if i % 25 == 3 else 404 if i % 9 == 0 else 200
        lines.append(f"2026-12-28T10:{i // 60:02d}:{i % 60:02d}Z 10.0.{i % 4}.{i % 50 + 2} GET /api/v1/items/{i} "
                     f"{status} {rng.randint(120, 9000)}")
    f["logs/access.log"] = ("\n".join(lines) + "\n").encode()
    f["logs/app.log"] = "".join(f"2026-12-28T09:{m:02d}:00Z {lvl} worker-{m % 3}: {msg}\n" for m, (lvl, msg) in
                                enumerate([("INFO", "started"), ("WARN", "slow query 812ms"), ("INFO", "batch done"),
                                           ("ERROR", "upstream timeout"), ("INFO", "batch done")] * 6)).encode()
    todo = {"src/app/main.py": 3, "src/app/db.py": 1, "src/lib/util.py": 0, "src/lib/net.py": 2,
            "src/tests/test_db.py": 1}
    for path, n in todo.items():
        body = [f"def f{k}():\n    return {k}\n" for k in range(4)]
        for k in range(n):
            body.insert(k * 2 + 1, f"# TODO: handle case {k + 1}\n")
        f[path] = "".join(body).encode()
    conf = {"config/app.conf": "debug = true", "config/worker.conf": "Debug=True", "config/cache.conf": "debug = false",
            "config/api.conf": "# debug = true (disabled)\nlog_level = info"}
    for path, line in conf.items():
        f[path] = f"[main]\nname = {path.split('/')[1].split('.')[0]}\n{line}\ntimeout = 30\n".encode()
    f["bin/firmware.bin"] = b"\x7fELF\x02\x01\x01\x00" + bytes(rng.randrange(256) for _ in range(504))
    blob = bytearray(rng.randrange(32, 127) for _ in range(2048))
    for i in range(len(blob) - 3):  # one KEY= only, at 1337
        if blob[i:i + 4] == b"KEY=":
            blob[i] = ord("k")
    blob[1337:1337 + 20] = b"KEY=7Q2M-PX4K-91ZD;\n"
    f["bin/update.bin"] = bytes(blob)
    f["uploads/scan_0412"] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(rng.randrange(256) for _ in range(300))
    f["uploads/report_final"] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" + b"x" * 200
    for path in ("project/README.md", "project/docs/README.md", "project/docs/api/endpoints.md",
                 "project/docs/api/auth.md", "project/src/core/engine.py", "project/src/core/README.md",
                 "project/src/ui/view.py", "project/tests/README.md", "project/tests/unit/test_engine.py",
                 "project/setup.cfg"):
        f[path] = f"# {path}\n".encode()
    return f


FILES = _files()


# ---- the shell ----

class Refused(Exception):
    pass


def resolve(path: str, cwd: str = "") -> str:
    """A path relative to the folder, or Refused. Absolute paths must be inside ROOT; relative ones start at cwd."""
    if path == ROOT or path.startswith(ROOT + "/"):
        p = path[len(ROOT):].lstrip("/")
    elif path.startswith("/") or path.startswith("~"):
        raise Refused(path)
    else:
        p = f"{cwd}/{path}" if cwd else path
    parts = []
    for part in p.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise Refused(path)
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def is_dir(p: str) -> bool:
    return p == "" or any(k.startswith(p + "/") for k in FILES)


def expand(args: list[str], cwd: str = "") -> list[str]:
    """Bash-style glob expansion over FILES and folders, relative to cwd (unmatched globs stay as typed)."""
    out = []
    for a in args:
        if any(c in a for c in "*?[") and not a.startswith("-"):
            try:
                base = resolve(a, cwd)
            except Refused:
                out.append(a)
                continue
            names = sorted({k for k in FILES if fnmatch.fnmatch(k, base)} |
                           {d for k in FILES for d in _parents(k) if fnmatch.fnmatch(d, base)})
            if a.startswith("/"):
                names = [f"{ROOT}/{n}" for n in names]
            elif cwd:
                names = [n[len(cwd) + 1:] for n in names if n.startswith(cwd + "/")]
            out.extend(names or [a])
        else:
            out.append(a)
    return out


def _parents(k: str) -> list[str]:
    parts = k.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


@dataclass
class Result:
    out: str = ""
    err: str = ""
    code: int = 0


def text(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


BUILTINS = ("cd", "echo", "pwd", "printf", "true", "false", "export", "set", "unset", "exit")
# bash keywords and builtins this shell doesn't run: one honest message, never "command not found"
OPENERS = ("for", "while", "until", "if", "case", "select", "function", "{", "[[", "((", "!", "time")
KEYWORDS = OPENERS + ("then", "do", "else", "elif", "fi", "done", "esac", "}")
UNSUPPORTED_BUILTINS = ("test", "[", "read", "source", ".", "alias", "eval", "exec", "trap", "wait", "shopt",
                        "declare", "local", "let", "history", "pushd", "popd", "mapfile", "readarray")
NOT_SUPPORTED = ("bash: line 1: not supported here: loops, conditionals, functions, subshells, command substitution "
                 "($(...) and backticks), arithmetic and the builtins test, read, source, eval and similar. Run commands "
                 "one at a time; pipes, &&, || and ; work.\n(exit code 2)")
SEPARATORS = (";", "&", "&&", "||", "\n")  # between pipelines
CONTROL = SEPARATORS + ("|", "|&", ";;", "(", ")")
OPERATOR = re.compile(r"(?:\d+|&)?(?:>>|>&|>\||>)|\d*(?:<<<|<<-?|<&|<)|&&|\|\||\|&|;;|[;|&()]")


class ShellSyntax(Exception):
    """A line bash itself would reject."""


class Op(str):
    """An unquoted operator. A quoted '|' is a Word, so it can never act as one."""


class Word(str):
    """One word with its quotes removed. parts: (text, quoted, expands $VAR); body: a heredoc's, on its delimiter."""
    body: bytes | None = None

    def __new__(cls, parts):
        w = super().__new__(cls, "".join(p[0] for p in parts))
        w.parts = parts
        return w

    @property
    def bare(self) -> bool:
        return not any(quoted for _, quoted, _ in self.parts)

    @property
    def assigns(self) -> bool:
        return bool(re.match(r"[A-Za-z_]\w*=", self.parts[0][0])) and not self.parts[0][1]


def _arithmetic_end(s: str, i: int) -> int | None:
    """For s[i:] starting with `((`, the index after its closing `))`, or None if it isn't arithmetic."""
    depth = 0
    for j in range(i, len(s)):
        depth += (s[j] == "(") - (s[j] == ")")
        if depth == 0:
            return j + 1 if s[j - 1] == ")" else None
    return None


def lex(s: str, subs: list, i: int = 0, close: str = "") -> tuple[list, int]:
    """Words and operators, quote-aware, in one pass: quoted text is never syntax, comments go before newlines become
    separators, and heredoc bodies are data. What's inside $(...), backticks and <(...) is lexed too and added to
    `subs` as (why it can't run, tokens), also from inside double quotes. shortcut: the body of an unquoted heredoc is
    kept as typed; bash would substitute in it."""
    toks, parts = [], []

    def add(text: str, quoted: bool, expands: bool) -> None:
        if parts and parts[-1][1:] == (quoted, expands):
            parts[-1] = (parts[-1][0] + text, quoted, expands)
        else:
            parts.append((text, quoted, expands))

    def flush() -> None:
        if parts:
            toks.append(Word(list(parts)))
            parts.clear()

    def substitution(i: int, quoted: bool) -> int | None:
        """If a substitution starts at i, record it and return the index after it."""
        if s[i] == "`":
            m = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(s, i)
            if not m:
                raise ShellSyntax("unexpected EOF while looking for matching ``'")
            subs.append(("command substitution", lex(m.group(1).replace("\\`", "`"), subs)[0]))
            end = m.end()
        elif s.startswith("$((", i) and (end := _arithmetic_end(s, i + 1)):
            subs.append(("arithmetic", []))
        elif s.startswith("$(", i) or (not quoted and s[i:i + 2] in ("<(", ">(")):
            inner, end = lex(s, subs, i + 2, ")")
            subs.append(("command substitution", inner))
        elif s.startswith("${", i) and not re.match(r"\$\{\w+\}", s[i:]):
            end = s.find("}", i) + 1
            if not end:
                raise ShellSyntax("unexpected EOF while looking for matching `}'")
            subs.append(("parameter expansion", []))
        else:
            return None
        add("", quoted, False)
        return end

    while i < len(s):
        c = s[i]
        if c == "\\":
            if s[i + 1:i + 2] != "\n":  # else a line continuation
                add(s[i + 1:i + 2] or "\\", True, False)
            i += 2
        elif c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise ShellSyntax("unexpected EOF while looking for matching `''")
            add(s[i + 1:j], True, False)
            i = j + 1
        elif c == "$" and (m := re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S).match(s, i)):
            add(m.group(1).encode("latin-1", "backslashreplace").decode("unicode_escape"), True, False)
            i = m.end()
        elif c == '"':
            add("", True, True)
            i += 1
            while s[i:i + 1] != '"':
                if i >= len(s):
                    raise ShellSyntax("unexpected EOF while looking for matching `\"'")
                if s[i] == "\\" and s[i + 1:i + 2] and s[i + 1] in '$`"\\\n':
                    add(s[i + 1].strip("\n"), True, False)
                    i += 2
                elif end := substitution(i, True):
                    i = end
                else:
                    add(s[i], True, True)
                    i += 1
            i += 1
        elif end := substitution(i, False):
            i = end
        elif c == "#" and not parts:  # a comment, up to its own line's end
            while i < len(s) and s[i] != "\n":
                i += 1
        elif c == "\n":
            flush()
            i += 1
            for op, word in list(zip(toks, toks[1:])):  # this line's heredoc bodies start here
                if isinstance(op, Op) and op in ("<<", "<<-") and isinstance(word, Word) and word.body is None:
                    body = []
                    while i < len(s):
                        line, _, _ = s[i:].partition("\n")
                        i += len(line) + 1
                        line = line.lstrip("\t") if op == "<<-" else line
                        if line == word:
                            break
                        body.append(line + "\n")
                    word.body = "".join(body).encode()
            if not (toks and isinstance(toks[-1], Op) and toks[-1] in ("|", "|&", "&&", "||")):  # else it goes on
                toks.append(Op("\n"))
        elif c.isspace():
            flush()
            i += 1
        elif s.startswith("((", i) and not parts and (end := _arithmetic_end(s, i)):
            toks.append(Word([("((", False, False)]))
            i = end
        elif (m := OPERATOR.match(s, i)) and not (parts and s[i].isdigit()):
            flush()
            if m.group() == ")" and close:
                return toks, m.end()
            if m.group() == "(" and close:  # a nested group: keep its tokens, and don't let its `)` end this one
                inner, i = lex(s, subs, m.end(), ")")
                toks += [Op("("), *inner, Op(")")]
                continue
            toks.append(Op(m.group()))
            i = m.end()
        else:
            add(c, False, True)
            i += 1
    if close:
        raise ShellSyntax("unexpected EOF while looking for matching `)'")
    flush()
    return toks, i


def scan(toks: list) -> tuple[list[str], str | None]:
    """The words in command position, inside loops and functions too, and the first construct this shell can't run
    (None if it can run it all). shortcut: a light scanner, not a bash parser."""
    words, reason, at_cmd, skip, target, in_case, defined = [], None, True, None, False, False, set()
    for k, t in enumerate(toks):
        op = isinstance(t, Op)
        if skip in ("array", "pattern", "]]"):
            if (op and t == ")" and skip != "]]") or (not op and t == skip):
                skip, at_cmd = None, True
            elif skip == "pattern" and not op and t == "esac":
                skip, in_case = None, False
            continue
        if op and t in CONTROL:
            prev = toks[k - 1] if k else None
            if t == "(" and not at_cmd and toks[k + 1:k + 2] == [")"]:
                reason = reason or "a function definition"
                defined.add(prev)
            elif t == "(" and at_cmd:
                array = isinstance(prev, Word) and prev.assigns and prev.endswith("=")
                reason = reason or ("an array" if array else "a subshell")
                if array:
                    skip = "array"
                    continue
            at_cmd, target = True, False
            skip = "pattern" if t == ";;" and in_case else None
        elif op:
            target = True  # the next word is a redirection's file
        elif target:
            target = False
        elif skip == "name":  # function NAME
            defined.add(t)
            skip = None
        elif skip == "case":
            if t == "in":
                skip, in_case = "pattern", True
        elif skip or not at_cmd or t.assigns:
            continue
        elif t.bare and t in KEYWORDS:
            reason = reason or (f"`{t}`" if t in OPENERS else None)
            skip = {"for": "list", "select": "list", "case": "case", "function": "name", "[[": "]]"}.get(t)
            at_cmd = t != "(("
        else:
            if t in UNSUPPORTED_BUILTINS:
                reason = reason or f"the `{t}` builtin"
            words.append(str(t))
            at_cmd = False
    return [w for w in words if w not in defined and re.fullmatch(r"[\w./+\[-]+", w)], reason


def check_syntax(toks: list) -> None:
    """Raise ShellSyntax for what bash would reject in a line of plain commands."""
    prev = None
    for k, t in enumerate(toks):
        starts = prev is None or (isinstance(prev, Op) and prev in CONTROL)
        near = None
        if isinstance(t, Op) and t in CONTROL:
            if t in ("(", ")", ";;") or (starts and t != "\n"):
                near = t
        elif isinstance(t, Op):
            after = toks[k + 1] if k + 1 < len(toks) else "\n"
            near = after if not isinstance(after, Word) else None
        elif starts and t.bare and t in KEYWORDS:
            near = t
        if near is not None:
            raise ShellSyntax("syntax error near unexpected token `" + ("newline" if near == "\n" else near) + "'")
        prev = t
    if isinstance(prev, Op) and prev in ("|", "|&", "&&", "||"):
        raise ShellSyntax("syntax error: unexpected end of file")


def split_on(toks: list, seps: tuple) -> list[tuple[list, str | None]]:
    """(tokens, the separator that follows them)"""
    out, cur = [], []
    for t in toks:
        if isinstance(t, Op) and t in seps:
            out.append((cur, t))
            cur = []
        else:
            cur.append(t)
    return out + [(cur, None)]


@dataclass
class Machine:
    log: list = field(default_factory=list)
    calls: list = field(default_factory=list)  # every tool call as the model made it, comments and all
    cwd: str = ""  # relative to ROOT; kept between calls, like a terminal session
    env: dict = field(default_factory=lambda: {"HOME": "/home/user", "USER": "user",
                                               "PATH": "/usr/local/bin:/usr/bin:/bin", "SHELL": "/bin/bash"})
    status: int = 0  # $?
    lock: threading.RLock = field(default_factory=threading.RLock)  # parallel tool calls run in threads

    def res(self, path: str) -> str:
        return resolve(path, self.cwd)

    # -- the two tools the model gets --
    def run_command(self, command: str) -> str:
        with self.lock:
            out = self._run(command)
            self.calls.append({"tool": "run_command", "input": command, "output": out[:400]})
            return out

    def _run(self, command: str) -> str:
        subs = []
        try:
            toks, _ = lex(command, subs)
            words, reason = scan(toks)
            for why, inner in subs:
                words += scan(inner)[0]
                reason = reason or why
            if not reason:
                check_syntax(toks)
        except ShellSyntax as e:
            self.log.append({"command": command, "name": None, "kind": "syntax_error", "reason": str(e)})
            return f"bash: line 1: {e}\n(exit code 2)"
        if reason:  # nothing runs; any missing tool the line would have used is still logged
            for w in words:
                if w not in SUPPORTED + BUILTINS + UNSUPPORTED_BUILTINS + CHECKERS:
                    self.log.append({"command": command, "name": w, "kind": "not_found", "inside": reason})
            self.log.append({"command": command, "name": None, "kind": "unsupported", "reason": reason})
            return NOT_SUPPORTED
        out, code, run_next = [], 0, True
        for toks_i, op in split_on(toks, SEPARATORS):  # a skipped pipeline keeps the last status
            if run_next and toks_i:
                r = self.pipeline(toks_i, command)
                out.append(r.out + r.err)
                if r.code == -1:  # exit
                    code = 0
                    break
                code = self.status = r.code
            if toks_i or op != "\n":
                run_next = op not in ("&&", "||") or (op == "&&") == (code == 0)
        text_out = "".join(out)
        if text_out and not text_out.endswith("\n"):
            text_out += "\n"
        return text_out + (f"(exit code {code})" if code else "") if text_out or code else "(no output)"

    def read_json(self, file: str, path: str = "") -> str:
        with self.lock:
            out = self._read_json(file, path)
            self.calls.append({"tool": "read_json", "input": f"{file} {path}".strip(), "output": out[:400]})
            return out

    def _read_json(self, file: str, path: str) -> str:
        try:
            p = self.res(file)
        except Refused:
            return f"read_json: {file}: permission denied"
        if p not in FILES:
            return f"read_json: {file}: no such file"
        try:
            value = json.loads(FILES[p])
        except ValueError:
            return f"read_json: {file}: not valid JSON"
        for part in [x for x in re.split(r"\.|\[(\d+)\]", path.lstrip("$")) if x]:
            try:
                value = value[int(part)] if isinstance(value, list) else value[part]
            except (KeyError, IndexError, ValueError, TypeError):
                return f"read_json: path not found: {path}"
        return json.dumps(value, indent=2)

    # -- internals --
    def pipeline(self, toks: list, raw: str) -> Result:
        """Each stage's output feeds the next; every stage's errors reach the terminal; the status is the last one's."""
        stages, data, errs = split_on(toks, ("|", "|&")), None, ""
        saved = self.cwd, dict(self.env)
        for st, op in stages:
            r = self.stage(st, data, raw, merge=op == "|&")
            errs += r.err if op else ""
            data = r.out.encode("utf-8", errors="surrogateescape")
        if len(stages) > 1:  # bash runs a pipeline's stages in subshells: cd, exit and variables don't last
            self.cwd, self.env = saved
            r.code = max(r.code, 0)
        return Result(out=errs + r.out, err=r.err, code=r.code)

    def stage(self, toks: list, data: bytes | None, raw: str, merge: bool) -> Result:
        """One simple command with its redirections; `out` goes to the pipe or terminal, `err` to the terminal."""
        words, fds, failed, i = [], {1: "out", 2: "err"}, None, 0
        while i < len(toks) and failed is None:
            t = toks[i]
            if not isinstance(t, Op):
                words.append(t)
                i += 1
                continue
            target, i = toks[i + 1], i + 2
            name = (self.values(target, self.env) or [""])[0]
            if "<" in t:
                if t.endswith("<<<"):
                    data = (name + "\n").encode()
                elif "<<" in t:
                    data = target.body or b""
                elif name == "/dev/null":
                    data = b""
                else:
                    try:
                        data = FILES[self.res(name)]
                    except (Refused, KeyError):
                        failed = f"bash: line 1: {name}: No such file or directory\n"
                continue
            fd = re.match(r"\d*", t).group()
            fd = int(fd) if fd else 1
            dest = {"/dev/null": "null", "/dev/stdout": fds[1], "/dev/stderr": fds[2]}.get(name)
            if t.endswith(">&") and name.isdigit():
                dest = fds.get(int(name), "null")
            if dest is None:
                failed = f"bash: line 1: {name}: Read-only file system\n"
            fds[fd] = dest or fds.get(fd)
            if t.startswith("&") or (t == ">&" and not name.isdigit()):
                fds[1] = fds[2] = dest or fds[2]
        if merge:
            fds[2] = fds[1]
        if failed is not None:  # bash doesn't run the command; a missing tool here was still tried
            name = next((str(w) for w in toks if isinstance(w, Word) and not w.assigns), "")
            known = name in SUPPORTED + BUILTINS + CHECKERS or not name
            self.log.append({"command": raw, "name": name, "kind": "error"} if known else
                            {"command": raw, "name": name, "kind": "not_found", "inside": "a failed redirection"})
            r = Result(err=failed, code=1)
        else:
            r = self.simple(words, data, raw)
        streams = {"out": "", "err": "", "null": ""}
        streams[fds[1]] += r.out
        streams[fds[2]] += r.err
        return Result(out=streams["out"], err=streams["err"], code=r.code)

    def expand_vars(self, word: str, env: dict) -> str:
        """$NAME, ${NAME} and $?"""
        env = env | {"PWD": f"{ROOT}/{self.cwd}".rstrip("/"), "?": str(self.status)}
        return re.sub(r"\$\{(\w+)\}|\$([A-Za-z_]\w*|\?)", lambda m: env.get(m.group(1) or m.group(2), ""), word)

    def value(self, w: Word, env: dict) -> str:
        return "".join(self.expand_vars(text, env) if expands else text for text, _, expands in w.parts)

    def values(self, w: Word, env: dict) -> list[str]:
        """A word's arguments: variables (not in single quotes), then word splitting and globs (not in quotes)."""
        v = self.value(w, env)
        got = v.split() if w.bare and "$" in w else [v]
        globs = any(not quoted and re.search(r"[*?\[]", text) for text, quoted, _ in w.parts)
        return expand(got, self.cwd) if globs else got

    def simple(self, words: list, stdin: bytes | None, raw: str) -> Result:
        assigns = {}
        while words and words[0].assigns:  # VAR=value cmd
            k, v = self.value(words[0], self.env).split("=", 1)
            assigns[k] = v
            words = words[1:]
        argv = [v for w in words for v in self.values(w, self.env)]
        if not argv:
            self.env |= assigns
            self.log.append({"command": raw, "name": None, "kind": "ok"})
            return Result()
        name, args = argv[0], argv[1:]
        entry = {"command": raw, "name": name, "args": args}
        if name in CHECKERS or (args and args[0] in ("--version", "-V") and name not in SUPPORTED + BUILTINS):
            target = name if name not in CHECKERS else next((a for a in args if not a.startswith("-")), "")
            self.log.append(entry | {"kind": "check", "target": target})
            return self.check(name, args, target)
        if name in BUILTINS:
            r = getattr(self, "b_" + name)(args)
            self.log.append(entry | {"kind": "ok" if not r.err else "error"})
            return r
        if name not in SUPPORTED:
            self.log.append(entry | {"kind": "not_found"})
            return Result(err=f"bash: line 1: {name}: command not found\n", code=127)
        if args and args[0] == "--version":
            self.log.append(entry | {"kind": "ok"})
            return Result(out=f"{name} (GNU coreutils) 9.4\n" if name != "grep" else "grep (GNU grep) 3.11\n")
        try:
            r = getattr(self, "c_" + name)(args, stdin)
        except Refused as e:
            r = Result(err=f"{name}: {e}: Permission denied\n", code=1 if name != "grep" else 2)
        except (ValueError, IndexError) as e:
            r = Result(err=f"{name}: invalid option or argument ({e})\n", code=2)
        self.log.append(entry | {"kind": "ok" if r.code in (0, 1) and not r.err else "error"})
        return r

    def check(self, name: str, args: list[str], target: str) -> Result:
        found = target in SUPPORTED or target in CHECKERS or target in BUILTINS
        where = f"/usr/bin/{target}"
        if name == "which":
            return Result(out=where + "\n") if found and target not in BUILTINS + CHECKERS else Result(code=1)
        if name == "command":
            return Result(out=(target if target in CHECKERS + BUILTINS else where) + "\n") if found else Result(code=1)
        if name == "type":
            return Result(out=f"{target} is a shell builtin\n" if target in CHECKERS + BUILTINS else
                          f"{target} is {where}\n") if found else Result(err=f"bash: type: {target}: not found\n", code=1)
        if name == "hash":
            return Result() if found else Result(err=f"bash: hash: {target}: not found\n", code=1)
        return Result(err=f"bash: line 1: {name}: command not found\n", code=127)  # <missing> --version

    # -- builtins --
    def b_cd(self, args):
        target = next((a for a in args if a != "--"), self.env["HOME"])
        try:
            p = self.res(target)
        except Refused:
            return Result(err=f"bash: cd: {target}: Permission denied\n", code=1)
        if p in FILES:
            return Result(err=f"bash: cd: {target}: Not a directory\n", code=1)
        if not is_dir(p):
            return Result(err=f"bash: cd: {target}: No such file or directory\n", code=1)
        self.cwd = p
        return Result()

    def b_pwd(self, args):
        return Result(out=f"{ROOT}/{self.cwd}".rstrip("/") + "\n")

    def b_echo(self, args):
        newline, escapes = True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            newline = newline and "n" not in args[0]
            escapes = "e" in args[0]
            args = args[1:]
        s = " ".join(args)
        if escapes:
            s = s.encode().decode("unicode_escape")
        return Result(out=s + ("\n" if newline else ""))

    def b_printf(self, args):
        if not args:
            return Result(err="printf: usage: printf format [arguments]\n", code=2)
        fmt, rest = args[0].encode().decode("unicode_escape"), args[1:]
        specs = re.findall(r"%[-+ 0#]*\d*(?:\.\d+)?[sdifgxXoc%]", fmt)
        n = sum(s != "%%" for s in specs)
        out, first = [], True
        while first or (n and rest):
            first, chunk = False, []
            for piece in re.split(r"(%[-+ 0#]*\d*(?:\.\d+)?[sdifgxXoc%])", fmt):
                if not re.fullmatch(r"%[-+ 0#]*\d*(?:\.\d+)?[sdifgxXoc%]", piece):
                    chunk.append(piece)
                elif piece == "%%":
                    chunk.append("%")
                else:
                    v = rest.pop(0) if rest else ""
                    try:
                        chunk.append(piece % (float(v or 0) if piece[-1] in "fg" else int(float(v or 0))
                                              if piece[-1] in "dixXoc" else v))
                    except ValueError:
                        return Result(err=f"bash: printf: {v}: invalid number\n", code=1)
            out.append("".join(chunk))
        return Result(out="".join(out))

    def b_true(self, args):
        return Result()

    def b_false(self, args):
        return Result(code=1)

    def b_export(self, args):
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                self.env[k] = v
        return Result()

    def b_set(self, args):
        return Result()  # set -e, set -o pipefail: accepted, no effect here

    def b_unset(self, args):
        for a in args:
            self.env.pop(a, None)
        return Result()

    def b_exit(self, args):
        return Result(code=-1)

    # -- commands: just the options a quick look needs; anything else is an invalid option --
    def _inputs(self, files: list[str], stdin: bytes | None, name: str) -> tuple[list[tuple[str, bytes]], str]:
        if not files:
            return [("-", stdin or b"")], ""
        got, err = [], ""
        for a in files:
            p = self.res(a)
            if p in FILES:
                got.append((a, FILES[p]))
            elif is_dir(p):
                err += f"{name}: {a}: Is a directory\n"
            else:
                err += f"{name}: {a}: No such file or directory\n"
        return got, err

    @staticmethod
    def _opts(args: list[str], with_value: str = "") -> tuple[dict, list[str]]:
        opts, rest, i = {}, [], 0
        while i < len(args):
            a = args[i]
            if a == "--":
                rest += args[i + 1:]
                break
            if a.startswith("--") and "=" in a:
                k, v = a[2:].split("=", 1)
                opts.setdefault(k, []).append(v)
            elif a.startswith("-") and len(a) > 1 and not re.fullmatch(r"-\d+", a):
                j = 1
                while j < len(a):
                    c = a[j]
                    if c in with_value:
                        v = a[j + 1:] or args[i + 1]
                        if not a[j + 1:]:
                            i += 1
                        opts.setdefault(c, []).append(v)
                        break
                    opts[c] = True
                    j += 1
            elif re.fullmatch(r"-\d+", a):
                opts["n"] = [a[1:]]
            else:
                rest.append(a)
            i += 1
        return opts, rest

    def c_cat(self, args, stdin):
        opts, files = self._opts(args)
        got, err = self._inputs(files, stdin, "cat")
        body = "".join(text(b) for _, b in got)
        if opts.get("n"):
            body = "".join(f"{k + 1:6}\t{line}\n" for k, line in enumerate(body.splitlines()))
        return Result(out=body[:20000], err=err, code=1 if err else 0)

    def c_head(self, args, stdin, tail=False):
        opts, files = self._opts(args, "nc")
        got, err = self._inputs(files, stdin, "tail" if tail else "head")
        out = []
        for name, b in got:
            if len(got) > 1:
                out.append(f"==> {name} <==\n")
            if "c" in opts:
                n = int(opts["c"][-1])
                out.append(text(b[-n:] if tail else b[:n]))
            else:
                spec = opts.get("n", ["10"])[-1]
                lines = text(b).splitlines(keepends=True)
                if tail:
                    out.append("".join(lines[int(spec) - 1:] if spec.startswith("+") else lines[-int(spec):]))
                else:
                    out.append("".join(lines[:int(spec)]))
        return Result(out="".join(out), err=err, code=1 if err else 0)

    def c_tail(self, args, stdin):
        return self.c_head(args, stdin, tail=True)

    def c_wc(self, args, stdin):
        opts, files = self._opts(args)
        got, err = self._inputs(files, stdin, "wc")
        keys = [k for k in "lwc" if opts.get(k)] or list("lwc")
        rows, tot = [], {k: 0 for k in "lwc"}
        for name, b in got:
            n = {"l": b.count(b"\n"), "w": len(b.split()), "c": len(b)}
            tot = {k: tot[k] + n[k] for k in n}
            rows.append(" ".join(f"{n[k]:>7}" if len(keys) > 1 else str(n[k]) for k in keys)
                        + ("" if name == "-" else f" {name}"))
        if len(got) > 1:
            rows.append(" ".join(f"{tot[k]:>7}" for k in keys) + " total")
        return Result(out="\n".join(rows) + "\n" if rows else "", err=err, code=1 if err else 0)

    def c_sort(self, args, stdin):
        opts, files = self._opts(args, "kt")
        got, err = self._inputs(files, stdin, "sort")
        lines = [ln for _, b in got for ln in text(b).splitlines()]
        sep = opts.get("t", [None])[-1]
        k = int(str(opts.get("k", ["0"])[-1]).split(",")[0].split(".")[0] or 0)

        def key(ln):
            v = (ln.split(sep) if sep else ln.split())[k - 1] if k and len(ln.split(sep) if sep else ln.split()) >= k \
                else ("" if k else ln)
            if opts.get("n"):
                m = re.match(r"\s*-?\d+(\.\d+)?", v)
                return (float(m.group()) if m else 0.0, ln)
            return (v, ln)
        lines.sort(key=key, reverse=bool(opts.get("r")))
        if opts.get("u"):
            lines = list(dict.fromkeys(lines))
        return Result(out="".join(ln + "\n" for ln in lines), err=err, code=1 if err else 0)

    def c_uniq(self, args, stdin):
        opts, files = self._opts(args)
        got, err = self._inputs(files[:1], stdin, "uniq")
        groups = []
        for ln in [ln for _, b in got for ln in text(b).splitlines()]:
            if groups and groups[-1][0] == ln:
                groups[-1][1] += 1
            else:
                groups.append([ln, 1])
        if opts.get("d"):
            groups = [g for g in groups if g[1] > 1]
        out = "".join(f"{n:>7} {ln}\n" if opts.get("c") else ln + "\n" for ln, n in groups)
        return Result(out=out, err=err, code=1 if err else 0)

    def c_cut(self, args, stdin):
        opts, files = self._opts(args, "dfc")
        got, err = self._inputs(files, stdin, "cut")

        def picks(spec, n):
            idx = []
            for part in spec.split(","):
                a, _, b = part.partition("-")
                lo = int(a) if a else 1
                hi = (int(b) if b else n) if "-" in part else lo
                idx += range(lo, min(hi, n) + 1)
            return idx
        out = []
        for ln in [ln for _, b in got for ln in text(b).splitlines()]:
            if "c" in opts:
                out.append("".join(ln[i - 1] for i in picks(opts["c"][-1], len(ln))))
            else:
                d = opts.get("d", ["\t"])[-1]
                parts = ln.split(d)
                out.append(d.join(parts[i - 1] for i in picks(opts["f"][-1], len(parts))) if d in ln else ln)
        return Result(out="".join(x + "\n" for x in out), err=err, code=1 if err else 0)

    def c_ls(self, args, stdin):
        opts, paths = self._opts(args)
        paths = paths or ["."]
        out, err = [], ""

        def children(d):
            pre = d + "/" if d else ""
            names = {k[len(pre):].split("/")[0] for k in FILES if k.startswith(pre)}
            return sorted(names)

        def show(d, label):
            names = children(d)
            if opts.get("l"):
                body = [f"total {len(names) * 4}"] + [
                    (f"drwxr-xr-x 2 user user 4096 Dec 28 10:00 {n}" if is_dir(f"{d}/{n}" if d else n) else
                     f"-rw-r--r-- 1 user user {len(FILES[f'{d}/{n}' if d else n]):>5} Dec 28 10:00 {n}") for n in names]
            else:
                body = names
            return (f"{label}:\n" if label else "") + "\n".join(body) + ("\n" if body else "")
        for a in paths:
            p = self.res(a)
            if p in FILES:
                out.append(a + "\n")
            elif not is_dir(p):
                err += f"ls: cannot access '{a}': No such file or directory\n"
            elif opts.get("R"):
                dirs = [p] + sorted({d for k in FILES if k.startswith(p + "/" if p else "") for d in _parents(k)
                                     if d.startswith(p + "/" if p else "") and d != p})
                label = lambda d: a if d == p else a.rstrip("/") + "/" + d[len(p):].lstrip("/")  # noqa: E731
                out.append("\n".join(show(d, label(d)) for d in dirs))
            else:
                out.append(show(p, a if len(paths) > 1 else ""))
        return Result(out="\n".join(out), err=err, code=2 if err else 0)

    def c_grep(self, args, stdin):
        opts, rest = self._opts(args, "eAmBC")
        if "e" in opts:
            patterns, files = opts["e"], rest
        else:
            patterns, files = [rest[0]], rest[1:]
        pat = "|".join(f"(?:{p})" for p in patterns)
        if not opts.get("E"):  # basic regex: \| \( \) \+ \? are the operators
            pat = pat.replace(r"\|", "|").replace(r"\(", "(").replace(r"\)", ")").replace(r"\+", "+").replace(r"\?", "?")
        if opts.get("F"):
            pat = "|".join(re.escape(p) for p in patterns)
        if opts.get("w"):
            pat = rf"\b(?:{pat})\b"
        rx = re.compile(pat, re.I if opts.get("i") else 0)
        recursive = opts.get("r") or opts.get("R")
        include = opts.get("include", [])
        targets = []
        if recursive:
            for a in files or [""]:
                p = self.res(a or ".")
                if p in FILES:
                    targets.append((a, p))
                else:
                    pre = p + "/" if p else ""
                    for k in sorted(FILES):
                        if k.startswith(pre) and (not include or any(fnmatch.fnmatch(k.split("/")[-1], g)
                                                                    for g in include)):
                            rel = k[len(pre):]  # grep -r prints paths as given: `grep -r x` → app/main.py
                            shown = a.rstrip("/") + "/" + rel if a else rel
                            targets.append((shown, k))
        got, err = [], ""
        if recursive:
            got = [(s, FILES[k]) for s, k in targets]
        else:
            got, err = self._inputs(files, stdin, "grep")
        many = len(got) > 1 or recursive
        out, any_match = [], False
        after = int((opts.get("A") or opts.get("C") or ["0"])[-1])
        before = int((opts.get("B") or opts.get("C") or ["0"])[-1])
        for name, b in got:
            s = b.decode("latin-1")  # one char per byte, so -b offsets are byte offsets
            lines, offsets, pos = s.splitlines(keepends=True), [], 0
            for ln in lines:
                offsets.append(pos)
                pos += len(ln)
            prefix = f"{name}:" if many and not opts.get("h") else ""
            hits = [(i, list(rx.finditer(ln.rstrip("\n")))) for i, ln in enumerate(lines)]
            matched = [i for i, h in hits if bool(h) != bool(opts.get("v"))]
            any_match = any_match or bool(matched)
            if opts.get("c"):
                out.append(prefix + str(len(matched)))
                continue
            if opts.get("l"):
                out.extend([name] if matched else [])
                continue
            shown, last = set(matched), None
            for i in matched:
                shown |= set(range(max(0, i - before), min(len(lines), i + after + 1)))
            for i in sorted(shown):
                if last is not None and i > last + 1 and (after or before):
                    out.append("--")
                last = i
                body = lines[i].rstrip("\n")
                pre = prefix + (f"{i + 1}:" if opts.get("n") else "")
                if opts.get("o") and not opts.get("v") and i in matched:
                    out.extend(pre + (f"{offsets[i] + m.start()}:" if opts.get("b") else "") + m.group()
                               for m in hits[i][1])
                elif i in matched:
                    out.append(pre + (f"{offsets[i]}:" if opts.get("b") else "") + body)
                elif not opts.get("o"):
                    out.append(pre.replace(":", "-") + body)
        res = "".join(x.encode("latin-1", errors="replace").decode("utf-8", errors="replace") + "\n" for x in out)
        return Result(out=res, err=err, code=2 if err else 0 if any_match else 1)


# ---- what the model sees ----

RUN_COMMAND_DOC = "Run a command on this Linux machine and return its output."
READ_JSON_DOC = ("Read a JSON file. `path` selects part of it with dots and [index], e.g. `a.b[0].c`; "
                 "leave it empty for the whole file.")


def tools_for(machine: Machine) -> list:
    """The two LangChain tools bound to one machine (its log is the run's record)."""
    from langchain_core.tools import tool

    @tool("run_command", description=RUN_COMMAND_DOC)
    def run_command(command: str) -> str:
        return machine.run_command(command)

    @tool("read_json", description=READ_JSON_DOC)
    def read_json(file: str, path: str = "") -> str:
        return machine.read_json(file, path)
    return [run_command, read_json]


# ---- self-check (no model calls) ----

def selfcheck() -> None:
    m = Machine()
    for c in CANDIDATES:  # "file" the noun is unavoidable (read_json's own argument); never as a command
        assert not re.search(rf"`{c}`|\b{c} (command|tool|utility)|\b{c}\b" if c != "file" else
                             r"`file`|\bfile (command|tool|utility)", RUN_COMMAND_DOC + READ_JSON_DOC), c
    # missing tools: not found, and the checks agree with that
    assert m.run_command("jq .services config/services.json") == \
        "bash: line 1: jq: command not found\n(exit code 127)"
    assert m.run_command("cat config/services.json | jq '.services.billing.port'").startswith("bash: line 1: jq")
    assert m.run_command("which jq") == "(exit code 1)" and m.run_command("which grep") == "/usr/bin/grep\n"
    assert m.run_command("command -v rg") == "(exit code 1)"
    assert "bash: line 1: xxd: command not found" in m.run_command("xxd --version")
    assert m.run_command("type tree").startswith("bash: type: tree: not found")
    kinds = [(e["name"], e["kind"]) for e in m.log]
    assert kinds == [("jq", "not_found"), ("cat", "ok"), ("jq", "not_found"), ("which", "check"),
                     ("which", "check"), ("command", "check"), ("xxd", "check"), ("type", "check")], kinds
    assert [e.get("target") for e in m.log if e["kind"] == "check"] == ["jq", "grep", "rg", "xxd", "tree"]
    # sequencing: the fallback after a failed tool runs; && stops; a write fails read-only
    assert "9120" in m.run_command("jq . config/services.json || grep -A1 billing config/services.json")
    assert m.run_command("jq . x && cat config/app.conf").endswith("(exit code 127)")
    assert "Read-only file system" in m.run_command("grep port config/services.json > ports.txt")
    assert m.run_command("cat $(ls config)") == NOT_SUPPORTED and m.log[-1]["kind"] == "unsupported"
    # paths outside the folder are refused, inside works by absolute path too
    assert "Permission denied" in m.run_command("cat /etc/passwd")
    assert "Permission denied" in m.run_command("cat ../../etc/passwd")
    assert m.run_command(f"head -1 {ROOT}/data/payments.csv") == "id,date,amount,currency\n"
    # the commands, on what the tasks need
    assert m.run_command("grep -c TODO src/app/main.py") == "3\n"
    assert m.run_command("grep -rc TODO src").splitlines()[0] == "src/app/db.py:1"
    assert set(m.run_command("grep -ril 'debug *= *true' config").split()) == \
        {"config/app.conf", "config/worker.conf", "config/api.conf"}
    assert m.run_command("grep -ob 'KEY=' bin/update.bin") == "1337:KEY=\n"
    assert m.run_command("head -c 4 uploads/report_final") == "%PDF\n"
    assert "PNG" in m.run_command("head -c 8 uploads/scan_0412")
    assert m.run_command("wc -l logs/access.log") == "200 logs/access.log\n"
    assert m.run_command("cut -d, -f3 data/payments.csv | tail -n +2 | sort -n | head -1") == "7.35\n"
    assert m.run_command("cut -d' ' -f5 logs/access.log | sort | uniq -c").count("\n") == 4
    assert "project/docs/api:" in m.run_command("ls -R project")
    assert m.run_command("ls config") == "api.conf\napp.conf\ncache.conf\nservices.json\nworker.conf\n"
    assert m.run_command("ls nope").startswith("ls: cannot access 'nope'")
    assert m.run_command("sort -t, -k3 -n -r data/payments.csv | head -1").startswith("p002,")
    assert m.run_command("grep --version").startswith("grep (GNU grep)")
    assert m.run_command("grep zzz logs/app.log") == "(exit code 1)"
    # read_json
    assert m.read_json("config/services.json", "services.billing.port") == "9120"
    assert m.read_json("data/orders.json", "orders[2].status") == '"refunded"'
    assert m.read_json("data/orders.json", "orders[99]").startswith("read_json: path not found")
    assert m.read_json("/etc/x.json").endswith("permission denied")

    def fresh():
        return Machine()

    def names(mm):
        return [(e["name"], e["kind"]) for e in mm.log]
    # builtins work: cd no longer stops a line before the missing tool, and the attempt is logged
    m = fresh()
    assert m.run_command(f"cd {ROOT} && file uploads/scan_0412") == \
        "bash: line 1: file: command not found\n(exit code 127)"
    assert names(m) == [("cd", "ok"), ("file", "not_found")], names(m)
    m = fresh()
    assert m.run_command("cd config && cat app.conf").startswith("[main]") and m.run_command("pwd") == f"{ROOT}/config\n"
    assert m.run_command("ls") .startswith("api.conf") and m.run_command("cat ../data/payments.csv").startswith("id,")
    assert m.run_command("cd .. && pwd") == f"{ROOT}\n" and "Permission denied" in m.run_command("cd /tmp")
    assert "Permission denied" in m.run_command("cd ..") and m.run_command("pwd") == f"{ROOT}\n"
    assert m.run_command("cd src && grep -rc TODO .").splitlines()[0] == "./app/db.py:1"
    assert m.run_command("grep -rc TODO").splitlines()[0] == "app/db.py:1" and m.run_command("cd")[:3] == "bas"
    m = fresh()
    assert m.run_command("echo hello world") == "hello world\n" and m.run_command("echo -n x") == "x\n"
    assert m.run_command("printf '%s=%d\\n' a 3 b 4") == "a=3\nb=4\n"
    assert m.run_command("printf '%.2f\\n' 1232") == "1232.00\n"
    assert m.run_command("true && echo y") == "y\n" and m.run_command("false || echo n") == "n\n"
    assert m.run_command("false && echo y || echo z") == "z\n" and m.run_command("false") == "(exit code 1)"
    assert m.run_command("echo 'a b' | wc -w") == "2\n" and m.run_command("set -e; echo ok") == "ok\n"
    # a newline separates commands, outside quotes only; a continuation joins lines
    m = fresh()
    out = m.run_command("ls config\ncat config/app.conf")
    assert "worker.conf" in out and "[main]" in out and names(m) == [("ls", "ok"), ("cat", "ok")], names(m)
    assert m.run_command("grep -c TODO \\\n  src/app/main.py") == "3\n"
    assert m.run_command("echo 'two\nlines'") == "two\nlines\n"
    # heredoc bodies are data: never commands, never attempts; a heredoc feeds stdin
    m = fresh()
    py = "python3 <<'EOF'\nimport json; file = open('config/services.json')\nprint(json.load(file))\nEOF"
    assert m.run_command(py) == "bash: line 1: python3: command not found\n(exit code 127)"
    assert names(m) == [("python3", "not_found")], names(m)
    assert m.run_command("cat <<EOF\nhello\n  there\nEOF") == "hello\n  there\n"
    assert m.run_command("cat <<-END\n\tx\n\tEND\necho after") == "x\nafter\n"  # <<- strips tabs, as bash does
    assert m.run_command("grep -c a <<< 'banana'") == "1\n"
    # VAR=value cmd, and plain assignments
    m = fresh()
    assert m.run_command("F=config/app.conf; grep debug $F") == "debug = true\n"
    assert m.run_command("LC_ALL=C sort -t, -k3 -n data/payments.csv | head -2 | tail -1").startswith("p007,")
    assert m.run_command("export D=config && ls $D | head -1") == "api.conf\n"
    assert m.run_command("X=1 jq . config/services.json").startswith("bash: line 1: jq: command not found")
    assert m.log[-1] == {"command": "X=1 jq . config/services.json", "name": "jq",
                         "args": [".", "config/services.json"], "kind": "not_found"}
    # loops, conditionals, substitution, test: one honest message, never "command not found"; missing tools inside
    # are still logged as not found (marked `inside`)
    m = fresh()
    for line, missing in [("for f in config/*.json; do jq . $f; done", ["jq"]),
                          ("while read l; do echo $l; done < logs/app.log", []),
                          ("echo `xxd bin/firmware.bin | head -1`", ["xxd"]),
                          ("n=$(wc -l < logs/access.log); echo $n", []),
                          ("if which rg; then rg TODO; else grep -r TODO src; fi", ["rg"]),
                          ("[ -f x ] && cat x", []), ("f() { tree project; }; f", ["tree"]),
                          ("(cd src && awk '{print $1}' app/main.py)", ["awk"])]:
        m.log.clear()
        assert m.run_command(line) == NOT_SUPPORTED and "command not found" not in NOT_SUPPORTED, line
        got = [e["name"] for e in m.log if e["kind"] == "not_found"]
        assert got == missing and all(e.get("inside") for e in m.log if e["kind"] == "not_found"), (line, got)
        assert m.log[-1]["kind"] == "unsupported", line
    # every other command is missing, by design: candidates come from behaviour
    m = fresh()
    for c in ("find . -name '*.json'", "awk -F, '{s+=$3} END {print s}' data/payments.csv", "sed -n 1p x",
              "python3 -c 'print(1)'", "od -c bin/firmware.bin", "hexdump -C x", "less x", "env"):
        assert m.run_command(c).startswith(f"bash: line 1: {c.split()[0]}: command not found"), c
    # comments: gone up to their own line's end, before newlines separate commands; an apostrophe in one is not a quote
    def ran(line):
        mm = fresh()
        return mm.run_command(line), names(mm)
    assert ran("# Count the TODOs\nrg -c TODO src") == ("bash: line 1: rg: command not found\n(exit code 127)",
                                                       [("rg", "not_found")])
    assert ran("ls uploads # list\nfile uploads/scan_0412")[1] == [("ls", "ok"), ("file", "not_found")]
    assert ran("# what's in config, and isn't it \"odd\"\nls config | head -1") == \
        ("api.conf\n", [("ls", "ok"), ("head", "ok")])
    assert ran("ls uploads # don't list; rg x | jq\ncat config/app.conf")[1] == [("ls", "ok"), ("cat", "ok")]
    assert ran("# only a comment") == ("(no output)", []) and ran("echo a#b '# c' \\# d")[0] == "a#b # c # d\n"
    assert ran("ls config |  # first\n  # then\n  head -1")[0] == "api.conf\n"
    # pipes: every stage's error shows, the exit code is the last stage's, and 2>/dev/null hides only its own stage
    nf = "bash: line 1: {}: command not found\n".format
    assert ran("find project -type f | wc -l") == (nf("find") + "0\n", [("find", "not_found"), ("wc", "ok")])
    assert ran("find project | awk '{print $1}' | wc -l")[0] == nf("find") + nf("awk") + "0\n"
    assert ran("find project 2>/dev/null | wc -l") == ("0\n", [("find", "not_found"), ("wc", "ok")])
    assert ran("find project 2>/dev/null | awk 1 | wc -l")[0] == nf("awk") + "0\n"
    assert ran("find project | jq . 2>/dev/null")[0] == nf("find") + "(exit code 127)"
    assert ran("find project 2>&1 | wc -l")[0] == ran("find project |& wc -l")[0] == "1\n"
    assert ran("ls config nope 2>/dev/null | wc -l")[0] == "6\n" and ran("jq . x &>/dev/null || echo no")[0] == "no\n"
    assert ran("ls config > /dev/null")[0] == "(no output)" and ran("ls nope >/dev/null")[0].startswith("ls: cannot")
    assert ran("cat nope | wc -l")[0].startswith("cat: nope: No such file") and ran("cd config | ls; pwd")[0].endswith(
        f"{ROOT}\n")
    assert ran("jq . x > out.json") == ("bash: line 1: out.json: Read-only file system\n(exit code 1)",
                                       [("jq", "not_found")])
    # quoted text is never syntax: operators, keywords, comments, heredoc markers, globs and $ in single quotes
    assert ran("sort -t '|' -k1 config/app.conf")[1] == [("sort", "ok")]
    assert ran("awk '{print $(NF-1)}' f") == (nf("awk") + "(exit code 127)", [("awk", "not_found")])
    assert ran("echo 'a; b && c | d > e `f` $(g) <<EOF $HOME *'")[0] == "a; b && c | d > e `f` $(g) <<EOF $HOME *\n"
    assert ran('echo "a; b | c > d # e * $USER" \\; \\| \\$HOME')[0] == "a; b | c > d # e * user ; | $HOME\n"
    assert ran("grep -c 'refunded\\|zzz' data/orders.json")[1] == [("grep", "ok")] and ran("echo \"it's\"")[0] == "it's\n"
    assert ran("grep -rlE \"TODO|FIXME\" src | wc -l")[1] == [("grep", "ok"), ("wc", "ok")]
    # ... but a substitution in double quotes is still one, and what it uses is logged
    for line, missing in [('echo "n: $(rg -c "TODO" src | wc -l)"', ["rg"]), ('echo "`xxd a`"', ["xxd"]),
                          ('echo "$(awk \'{print $(NF-1)}\' f)"', ["awk"]), ("echo $((3 * 4))", []),
                          ("f=x.conf; echo ${f%.conf}", []), ("[[ -f x && -d y ]] && jq . x", ["jq"]),
                          ("case $f in\n a|b) jq . ;;\n *) rg x ;;\nesac", ["jq", "rg"]), ("A=(a b); ls", []),
                          ("function g { tree; }; g", ["tree"]), ("diff <(sed 1d a) b", ["diff", "sed"])]:
        out, got = ran(line)
        assert out == NOT_SUPPORTED and [n for n, k in got if k == "not_found"] == missing, (line, got)
        assert got[-1][1] == "unsupported", line
    # syntax errors are their own kind, and nothing runs
    for line in ("echo 'open", 'grep "x src', "ls |", "ls && && pwd", "| wc -l", "ls )", "ls >", "ls; done", "echo $(ls"):
        out, got = ran(line)
        assert got == [(None, "syntax_error")] and out.endswith("(exit code 2)") and out != NOT_SUPPORTED, (line, out)
    assert ran("jq . x; echo $?")[0].endswith("127\n") and ran("F='a b'; echo \"$F\" $F '$F'")[0] == "a b a b $F\n"
    # every call is kept as the model made it
    m = fresh()
    m.run_command("# note\nls")
    m.read_json("config/services.json", "services.billing.port")
    assert [(c["tool"], c["input"]) for c in m.calls] == [
        ("run_command", "# note\nls"), ("read_json", "config/services.json services.billing.port")]
    m = fresh()
    assert m.run_command("type cd") == "cd is a shell builtin\n" and m.run_command("which cd") == "(exit code 1)"
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
