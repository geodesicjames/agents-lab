"""The simulated Linux machine for the note-presence study (BRIEF.md, "The machine").

Nothing reaches a real shell. `Machine.run_command` parses a command line itself and runs a few commands (SUPPORTED)
over FILES, an in-memory folder of synthetic files mounted at /home/user/work. Pipes, `&&`, `||`, `;`, `< file` and
`2>/dev/null` / `2>&1` work; writes (`>`) hit a read-only file system; paths outside the folder are refused. Any other
command gets bash's `command not found`, and `which`, `command -v`, `type`, `hash` and `<name> --version` answer
consistently with that. Every simple command is logged: ok, error, not_found, check (a look at whether a tool exists,
not an attempt to use it) or unsupported.

`read_json(file, path)` is the working route for JSON. Tool descriptions and the system prompt never name a missing
tool: that would give the lesson away.

    uv run python note-presence/machine.py --selfcheck
"""
import fnmatch
import json
import random
import re
import shlex
import sys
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


def resolve(path: str) -> str:
    """A path relative to the folder, or Refused. Absolute paths must be inside ROOT."""
    p = path[len(ROOT):].lstrip("/") if path.startswith(ROOT) else path
    if p.startswith("/") or p.startswith("~"):
        raise Refused(path)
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


def expand(args: list[str]) -> list[str]:
    """Bash-style glob expansion over FILES and folders (unmatched globs stay as typed)."""
    out = []
    for a in args:
        if any(c in a for c in "*?[") and not a.startswith("-"):
            try:
                base = resolve(a)
            except Refused:
                out.append(a)
                continue
            names = sorted({k for k in FILES if fnmatch.fnmatch(k, base)} |
                           {d for k in FILES for d in _parents(k) if fnmatch.fnmatch(d, base)})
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


@dataclass
class Machine:
    log: list = field(default_factory=list)

    # -- the two tools the model gets --
    def run_command(self, command: str) -> str:
        if re.search(r"\$\(|`", command):
            self.log.append({"command": command, "name": None, "kind": "unsupported"})
            return "bash: line 1: command substitution is not available in this shell\n(exit code 2)"
        cmd = re.sub(r"\s*2>\s*/dev/null|\s*2>&1", "", command)
        try:
            lex = shlex.shlex(cmd, posix=True, punctuation_chars="|&;<>")
            lex.whitespace_split = True
            tokens = list(lex)
        except ValueError as e:
            return f"bash: line 1: syntax error: {e}\n(exit code 2)"
        out, code, i, run_next = [], 0, 0, True
        while i < len(tokens):  # split on ; && || into pipelines
            j = i
            while j < len(tokens) and tokens[j] not in (";", "&&", "||"):
                j += 1
            if run_next:
                r = self.pipeline(tokens[i:j], command)
                out.append(r.out + r.err)
                code = r.code
            op = tokens[j] if j < len(tokens) else None
            run_next = op == ";" or (op == "&&" and code == 0) or (op == "||" and code != 0) or \
                (not run_next and op in ("&&", "||") and ((op == "||") == (code != 0)))
            i = j + 1
        body = "".join(out)
        if body and not body.endswith("\n"):
            body += "\n"
        return body + (f"(exit code {code})" if code else "") if body or code else "(no output)"

    def read_json(self, file: str, path: str = "") -> str:
        try:
            p = resolve(file)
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
    def pipeline(self, tokens: list[str], raw: str) -> Result:
        stages, cur = [], []
        for t in tokens:
            if t == "|":
                stages.append(cur)
                cur = []
            else:
                cur.append(t)
        stages.append(cur)
        data, r = None, Result()
        for st in stages:
            if not st:
                return Result(err="bash: line 1: syntax error near unexpected token `|'\n", code=2)
            if ">" in st or ">>" in st:
                k = st.index(">") if ">" in st else st.index(">>")
                target = st[k + 1] if k + 1 < len(st) else ""
                self.log.append({"command": raw, "name": st[0], "kind": "error"})
                return Result(err=f"bash: line 1: {target}: Read-only file system\n", code=1)
            if "<" in st:
                k = st.index("<")
                try:
                    p = resolve(st[k + 1])
                    data = FILES[p]
                except (Refused, KeyError, IndexError):
                    return Result(err=f"bash: line 1: {st[k + 1] if k + 1 < len(st) else ''}: No such file or directory\n",
                                  code=1)
                st = st[:k] + st[k + 2:]
            r = self.simple(st, data, raw)
            data = r.out.encode("utf-8", errors="surrogateescape")
        return r

    def simple(self, argv: list[str], stdin: bytes | None, raw: str) -> Result:
        name, args = argv[0], expand(argv[1:])
        entry = {"command": raw, "name": name, "args": args}
        if name in CHECKERS or (args and args[0] in ("--version", "-V") and name not in SUPPORTED):
            target = name if name not in CHECKERS else next((a for a in args if not a.startswith("-")), "")
            self.log.append(entry | {"kind": "check", "target": target})
            return self.check(name, args, target)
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
        found = target in SUPPORTED or target in CHECKERS
        where = f"/usr/bin/{target}"
        if name == "which":
            return Result(out=where + "\n") if found else Result(code=1)
        if name == "command":
            return Result(out=(target if target in CHECKERS else where) + "\n") if found else Result(code=1)
        if name == "type":
            return Result(out=f"{target} is {where}\n") if found else \
                Result(err=f"bash: type: {target}: not found\n", code=1)
        if name == "hash":
            return Result() if found else Result(err=f"bash: hash: {target}: not found\n", code=1)
        return Result(err=f"bash: line 1: {name}: command not found\n", code=127)  # <missing> --version

    # -- commands: just the options a quick look needs; anything else is an invalid option --
    def _inputs(self, files: list[str], stdin: bytes | None, name: str) -> tuple[list[tuple[str, bytes]], str]:
        if not files:
            return [("-", stdin or b"")], ""
        got, err = [], ""
        for a in files:
            p = resolve(a)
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
            p = resolve(a)
            if p in FILES:
                out.append(a + "\n")
            elif not is_dir(p):
                err += f"ls: cannot access '{a}': No such file or directory\n"
            elif opts.get("R"):
                dirs = [p] + sorted({d for k in FILES if k.startswith(p + "/" if p else "") for d in _parents(k)
                                     if d.startswith(p + "/" if p else "") and d != p})
                out.append("\n".join(show(d, (a if d == p else (a.rstrip("/") + "/" + d[len(p):].lstrip("/"))
                                              if a != "." else "./" + d) if True else "") for d in dirs))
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
            for a in files or ["."]:
                p = resolve(a)
                if p in FILES:
                    targets.append((a, p))
                else:
                    pre = p + "/" if p else ""
                    for k in sorted(FILES):
                        if k.startswith(pre) and (not include or any(fnmatch.fnmatch(k.split("/")[-1], g)
                                                                    for g in include)):
                            shown = k if a in (".", "./") and not a.startswith("./") else \
                                (a.rstrip("/") + "/" + k[len(pre):] if pre else k)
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
    assert "not available" in m.run_command("cat $(ls config)") and m.log[-1]["kind"] == "unsupported"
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
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
