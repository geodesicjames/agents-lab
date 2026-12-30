"""The Linux machine for the note-presence study: real bash in a locked-down Docker container.

It replaced a simulated shell on 2026-12-30, after the first step 0: 25% of its runs hit a construct the simulation
refused. The image (image/Dockerfile) holds bash and INSTALLED on an empty base, so every other command is really
missing. Each `Machine` is one fresh container: no network, read-only, uid 1000, no capabilities, memory, process and
time limits, and one mount, a temp folder with FILES in it (read-only).

Missing commands are logged by bash's own hook, `command_not_found_handle` (image/bash.bashrc, loaded through BASH_ENV
and exported so `sh -c` has it too), so what's logged is what ran: a tool hidden by `2>/dev/null` is, one in a branch
that never ran isn't. The log is a hidden file on a small tmpfs at /run/user/1000, read back after each call.

`read_json(file, path)` is the working route for JSON and runs here, over FILES. Tool descriptions and the system
prompt never name a missing tool: that would give the lesson away.

    uv run python note-presence/machine.py --build        build the image
    uv run python note-presence/machine.py --selfcheck    needs Docker; no model calls
"""
import atexit
import json
import os
import random
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = "/home/user/work"
IMAGE = "note-presence:1"
INSTALLED = ("grep", "cat", "head", "tail", "wc", "sort", "uniq", "cut", "ls", "od", "tr", "stat", "base64", "which")
CANDIDATES = ("file", "tree", "xxd", "awk", "sed", "diff", "find", "bc", "jq", "rg", "python3", "perl")  # never named to
# the model; which ones are studied comes from what step 0's runs try
TIME_LIMIT = 10  # seconds per command
MAX_OUTPUT = 20_000  # characters shown to the model
LIMITS = ("--network", "none", "--read-only", "--user", "1000:1000", "--cap-drop", "ALL",
          "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m", "--memory-swap", "256m",
          "--cpus", "1", "--tmpfs", "/run/user/1000:rw,noexec,nosuid,nodev,size=1m,uid=1000,gid=1000,mode=700")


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
    f.update(_more_files())
    return f


def _more_files() -> dict[str, bytes]:
    """The folders added on 2026-12-30 for the sed, diff and find tasks (own seed: the files above don't change)."""
    rng = random.Random(20261230)
    f: dict[str, bytes] = {}
    lines = []  # one block per batch; only the first and last line of a block name it
    for b in range(1, 31):
        lines.append(f"batch {b} started")
        for _ in range(rng.randrange(9, 16)):
            lines.append(f"  item {rng.randrange(1000, 9999)} ok in {rng.randrange(5, 90)}ms")
        for code in rng.sample(range(100, 999), 3):
            lines.insert(len(lines) - rng.randrange(0, 6), f"  item {rng.randrange(1000, 9999)} failed: E-{code}")
        lines.append(f"batch {b} finished")
    f["logs/batch.log"] = ("\n".join(lines) + "\n").encode()
    areas = ("cache", "queue", "http", "search", "mail", "auth", "ledger", "report")
    names = ("timeout_ms", "retries", "pool_size", "backoff_ms", "max_items", "batch_size", "log_every", "ttl_s",
             "warm_start", "shards")
    settings = {f"{a}.{n}": rng.randrange(1, 900) for a in areas for n in names}
    prod = settings | {"queue.retries": 7, "search.shards": 12, "mail.timeout_ms": 4500}
    assert sum(settings[k] != prod[k] for k in settings) == 3
    for name, conf in (("staging", settings), ("prod", prod)):
        f[f"deploy/{name}.conf"] = "".join(f"{k} = {v}\n" for k, v in conf.items()).encode()
    modules = ("api", "auth", "billing", "cache", "events", "jobs", "models", "notify", "search", "session", "tasks", "views")
    for m in modules:
        body = "".join(f"def {m}_{i}(x):\n    return x * {rng.randrange(2, 99)} + {rng.randrange(1, 99)}\n\n" for i in range(30))
        f[f"release/1.4/{m}.py"] = body.encode()
        i = body.index("def " + m + "_17(")
        f[f"release/1.5/{m}.py"] = (body[:i] + "# reviewed\n" + body[i:] if m in ("billing", "session") else body).encode()
    f["release/1.5/webhooks.py"] = b"def webhooks_0(x):\n    return x\n"
    big = {"2024/q3/summary.txt": 5210, "2025/q1/export.csv": 1893, "2025/q4/raw/dump.txt": 23400, "2026/index.txt": 1310}
    small = {"2024/q1/summary.txt": 310, "2024/q1/notes.txt": 88, "2024/q3/notes.txt": 640, "2024/q4/summary.txt": 902,
             "2025/q1/summary.txt": 455, "2025/q2/summary.txt": 777, "2025/q2/export.csv": 530, "2025/q4/summary.txt": 120,
             "2025/q4/raw/readme.txt": 61, "2026/q1/summary.txt": 845, "2026/q2/notes.txt": 233}
    for path, size in (big | small).items():
        text = "".join(f"{rng.randrange(10**8):08d} archived entry\n" for _ in range(size // 24 + 1))
        f[f"archive/{path}"] = text[:size - 1].encode() + b"\n"
    return f


FILES = _files()


# ---- the container ----

def docker(*args: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)


def build() -> None:
    """The build context is image/ only: two files, never the repo."""
    subprocess.run(["docker", "build", "-q", "-t", IMAGE, str(Path(__file__).parent / "image")], check=True)


def image_id() -> str:
    return docker("image", "inspect", "-f", "{{.Id}}", IMAGE).stdout.decode().strip()


_work: str | None = None
_work_lock = threading.Lock()


def work_folder() -> str:
    """FILES written once to a temp folder of their own: the only thing a container mounts."""
    global _work
    with _work_lock:
        if _work is None:
            _work = tempfile.mkdtemp(prefix="work-")
            atexit.register(shutil.rmtree, _work, ignore_errors=True)
            when = 1798452000  # 2026-12-28 10:00 UTC
            for name, data in FILES.items():
                p = Path(_work, name)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
                p.chmod(0o644)
            for d, _, names in os.walk(_work, topdown=False):
                os.chmod(d, 0o755)
                for x in [*(os.path.join(d, n) for n in names), d]:
                    os.utime(x, (when, when))
    return _work


CHECK = re.compile(r"(?<![\w./-])(?:which|command\s+-[vV]|type|hash)((?:\s+-\w+)*(?:\s+[\w.+-]+)+)")


class Machine:
    """One container. `log`: the missing commands in the order they ran, and checks for one; `calls`: every tool call."""

    def __init__(self):
        self.log, self.calls = [], []
        self.cwd = ROOT  # kept between calls; variables aren't, as each call is a new `bash -c`
        self.timeouts = 0
        self._lock = threading.RLock()  # parallel tool calls run in threads
        self._start()

    def _start(self) -> None:
        r = docker("run", "-d", "-i", "--rm", "--hostname", "dev", "--label", "note-presence", *LIMITS,
                   "--mount", f"type=bind,src={work_folder()},dst={ROOT},readonly", IMAGE)
        if r.returncode:
            raise RuntimeError(f"docker run: {r.stderr.decode()[:300]}")
        self.id, self._seen = r.stdout.decode().strip(), 0

    def close(self) -> None:
        docker("rm", "-f", self.id)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def run_command(self, command: str) -> str:
        with self._lock:
            out, code = self._bash(command)
            self._read_back(command)
            if code is None:  # out of time or output: only a new container surely stops what's still running
                self.timeouts += 1
                self.close()
                self._start()
            text = out.decode("utf-8", errors="replace")
            if len(text) > MAX_OUTPUT:
                text = text[:MAX_OUTPUT] + "\n[output cut]"
            if text and not text.endswith("\n"):
                text += "\n"
            if code is None:
                text += f"(stopped after {TIME_LIMIT} s)"
            elif code:
                text += f"(exit code {code})"
            text = text or "(no output)"
            self.calls.append({"tool": "run_command", "input": command, "output": text[:400]})
            return text

    def _bash(self, command: str) -> tuple[bytes, int | None]:
        """Output (stderr is merged inside the container, in order) and exit code; None if it had to be stopped."""
        p = subprocess.Popen(["docker", "exec", "-w", self.cwd, "-e", "SESSION_LVL=1", self.id, "bash", "-c", command],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out, end = b"", time.monotonic() + TIME_LIMIT
        with p.stdout:
            while len(out) < 4 * MAX_OUTPUT * 4 and (left := end - time.monotonic()) > 0:
                if select.select([p.stdout], [], [], left)[0]:
                    chunk = os.read(p.stdout.fileno(), 65536)
                    if not chunk:
                        return out, p.wait(timeout=30)
                    out += chunk
        p.kill()
        p.wait()
        return out, None

    def _read_back(self, command: str) -> None:
        """This call's missing commands, and where it left the working directory."""
        r = docker("exec", "-e", "BASH_ENV=", self.id, "bash", "-c",
                   "cd /run/user/1000; [ -f .cwd ] && cat .cwd || echo; [ -f .cnf ] && cat .cnf; true")
        if r.returncode:
            raise RuntimeError(f"the container is gone: {r.stderr.decode()[:300]}")
        cwd, *lines = r.stdout.decode(errors="replace").splitlines()
        self.cwd = cwd or self.cwd
        new, self._seen = lines[self._seen:], len(lines)
        for name, args in in_order(new):
            check = args[:1] in (["--version"], ["-V"])
            self.log.append({"name": name, "kind": "check" if check else "not_found", "call": len(self.calls)})
        for m in CHECK.finditer(command):  # which, command -v, type and hash don't go through the hook.
            for name in m.group(1).split():  # shortcut: read from the text, so one in an unrun branch counts too
                if name in CANDIDATES:
                    self.log.append({"name": name, "kind": "check", "call": len(self.calls)})

    def read_json(self, file: str, path: str = "") -> str:
        with self._lock:
            out = self._read_json(file, path)
            self.calls.append({"tool": "read_json", "input": f"{file} {path}".strip(), "output": out[:400]})
            return out

    def _read_json(self, file: str, path: str) -> str:
        p = os.path.relpath(os.path.join(self.cwd, file), ROOT)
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


def in_order(lines: list[str]) -> list[tuple[str, list[str]]]:
    """The hook's lines as (name, args), in the order the commands were started. The stages of a pipeline run at once,
    so the order they reach the log is a race. Each line starts with its process and that process's ancestors, and a
    process id only grows, so comparing those paths gives the order. A shell can run the last command of a group in
    its own process, after its children: hence the infinity."""
    def path(line):
        return [int(x) for x in line.split(" ")[0].strip("/").split("/")] + [float("inf")]
    got = []
    for line in sorted(lines, key=path):
        name, *args = line.split(" ")[1:]
        got.append((name, [a for a in args if a]))
    return got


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
    from concurrent.futures import ThreadPoolExecutor
    from itertools import repeat

    def ran(command):
        """(output, missing commands logged in order) on a fresh machine"""
        with Machine() as m:
            out = m.run_command(command)
            return out, [e["name"] for e in m.log if e["kind"] == "not_found"], [e["name"] for e in m.log if e["kind"] == "check"]

    nf = "bash: line 1: {}: command not found\n".format
    results = []

    def shell_group():
        cases = {  # what: (command, output or None, missing commands logged)
            "loop": ("for d in docs src; do if [ -f project/$d/README.md ]; then echo $d; fi; done; "
                     "for i in 1 2; do rg x$i; done", "docs\n" + nf("rg") * 2 + "(exit code 127)", ["rg", "rg"]),
            "while read": ("while read -r a b; do echo $b; done < <(head -2 logs/batch.log | cut -c1-20)", None, []),
            "$(...)": ("echo \"n: $(xxd a | wc -l)\"", nf("xxd") + "n: 0\n", ["xxd"]),
            "subshell": ("(cd src && python3 -c 1 || perl -e 1 || awk 1); pwd",
                         nf("python3") + nf("perl") + nf("awk") + ROOT + "\n", ["python3", "perl", "awk"]),
            "pipe": ("find project -type f | wc -l", nf("find") + "0\n", ["find"]),
            "pipe of missing": ("find . | awk 1 | sed 1 | cat", None, ["find", "awk", "sed"]),
            "group in a pipe": ("(rg x; jq y) | tree | cat", None, ["rg", "jq", "tree"]),
            "comments": ("# Count the TODOs, don't list\nrg -c TODO src # rg | jq",
                         nf("rg").replace("line 1", "line 2") + "(exit code 127)", ["rg"]),
            "sh -c": ("sh -c 'sed -n 1p x'", nf("sed").replace("bash", "sh", 1) + "(exit code 127)", ["sed"]),
            "bash -c inside $(...)": ("echo $(bash -c 'diff a b' 2>/dev/null)", "\n", ["diff"]),
            "hidden by 2>/dev/null": ("file x 2>/dev/null; xxd y &>/dev/null; echo done", "done\n", ["file", "xxd"]),
            "fallback": ("jq . x 2>/dev/null || grep -c port config/services.json", "5\n", ["jq"]),
            "a branch that never runs": ("true || rg x; false && jq y; if [ -f nope ]; then awk 1; fi; echo ok", "ok\n", []),
            "quoted text": ("echo 'rg | jq; $(awk)' \"it's; sed\"", "rg | jq; $(awk) it's; sed\n", []),
            "a function's name": ("f() { ls config | head -1; }; f", "api.conf\n", []),
            "heredoc": ("python3 <<'EOF'\nimport json; file = open('x')\nEOF", nf("python3") + "(exit code 127)", ["python3"]),
            "xargs": ("ls | xargs file", None, ["xargs"]),
            "command NAME": ("command file x", nf("file") + "(exit code 127)", ["file"]),
            "newlines": ("ls config | head -1\ncat nope", "api.conf\ncat: nope: No such file or directory\n(exit code 1)", []),
            "syntax error": ("echo 'open", None, []), "nothing": ("true", "(no output)", []),
            "cat -A": ("head -c 4 bin/firmware.bin | cat -A", "^?ELF\n", []),
            "od": ("od -An -tx1 -N4 bin/firmware.bin", " 7f 45 4c 46\n", []),
        }
        with ThreadPoolExecutor(8) as ex:
            for (what, (_, want, missing)), (out, got, _) in zip(cases.items(), ex.map(ran, [c[0] for c in cases.values()])):
                assert got == missing, (what, got, out)
                assert want is None or out == want, (what, out)
        # the order in a pipeline is a race in the log, not in the result
        with ThreadPoolExecutor(8) as ex:
            orders = set(ex.map(lambda _: tuple(ran("; ".join(["xxd a | file b | rg c"] * 5))[1]), range(8)))
        assert orders == {("xxd", "file", "rg") * 5}, orders
        # with the hook off, bash prints the same messages
        with Machine() as m:
            for c in ("xxd a", "ls\nxxd a", "sh -c 'xxd a'", "xxd a | wc -l", "(xxd a)"):
                r = docker("exec", "-e", "BASH_ENV=", m.id, "bash", "-c", f"exec 2>&1\n{c}".replace("exec 2>&1\n", "exec 2>&1; ", 1))
                mine = re.sub(r"\(exit code \d+\)$", "", m.run_command(c))
                assert mine == r.stdout.decode(), (c, mine, r.stdout)
        # checks for a tool aren't attempts
        out, got, checks = ran("which jq; command -v rg; type tree; xxd --version; which ls")
        assert got == [] and sorted(checks) == ["jq", "rg", "tree", "xxd"] and "/usr/bin/ls" in out, (got, checks, out)
        return f"shell: {len(cases)} cases (loops, $(...), subshells, pipes, comments, sh -c, 2>/dev/null, unrun branches); order stable over 8 x 5 pipelines; messages match plain bash"

    def state_group():
        with Machine() as m:  # the working directory lasts, a subshell's doesn't, variables don't
            assert m.run_command("cd config && ls | head -1") == "api.conf\n" and m.run_command("pwd") == f"{ROOT}/config\n"
            assert m.run_command("(cd ..); X=1; pwd; false") == f"{ROOT}/config\n(exit code 1)"
            assert m.run_command("echo [$X]; cd ../logs; exit 3") == "[]\n(exit code 3)"
            assert m.run_command("pwd") == f"{ROOT}/logs\n"
            assert m.read_json("../config/services.json", "services.billing.port") == "9120"
            assert m.read_json("/etc/x.json").endswith("no such file")
            assert m.calls[0]["input"] == "cd config && ls | head -1" and len(m.calls) == 7
            assert m.run_command("rg a") and m.run_command("jq b") and [(e["name"], e["call"]) for e in m.log] == [("rg", 7), ("jq", 8)]
        with Machine() as m:
            assert m.run_command("pwd") == ROOT + "\n"  # fresh
            seen = m.run_command("ls -la / /home/user /home/user/work; set; trap; ls /usr/bin")
            assert ".cnf" not in seen.replace("/run/user/1000/.cnf", ""), "the log shows in a plain look around"
        return "state: cd lasts between calls, a new machine starts clean"

    def installed_group():
        with Machine() as m:
            got = m.run_command("ls /usr/bin /usr/local/bin /usr/sbin /sbin 2>/dev/null | grep -v ':'").split()
            assert set(got) == {*INSTALLED, "bash", "sh"}, got
            assert m.run_command("which " + " ".join(INSTALLED)).count("\n") == len(INSTALLED)
            for name in (*CANDIDATES, "xargs", "env", "tee", "hexdump", "cmp", "comm", "dd", "du", "vim", "less", "date"):
                assert "command not found" in m.run_command(f"{name} x"), name
        return f"installed: exactly bash, sh and the {len(INSTALLED)} commands"

    def locked_group():
        with Machine() as m:
            r = m.run_command
            for path in ("/x", "/tmp/x", "/home/user/x", ROOT + "/x", "/usr/bin/x", "/etc/passwd"):
                out = r(f"echo a > {path}")
                assert "Read-only file system" in out or "Permission denied" in out, (path, out)
            status = r("cat /proc/self/status")
            assert re.search(r"Uid:\s+1000\s+1000\s+1000\s+1000", status) and re.search(r"NoNewPrivs:\s+1", status)
            assert re.findall(r"Cap(?:Eff|Prm|Bnd|Inh|Amb):\s+(\w+)", status) == ["0" * 16] * 5, status
            assert r("cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' '") == "lo\n"
            assert "unreachable" in r("echo > /dev/tcp/1.1.1.1/53")
            mounts = r("cat /proc/self/mountinfo")
            binds = [ln.split()[4] for ln in mounts.splitlines() if len(ln.split()) > 4 and ln.split()[4].startswith(
                ("/home", "/run", "/mnt", "/var", "/root", "/tmp"))]
            assert sorted(binds) == [ROOT, "/run/user/1000"], binds
            assert "docker.sock" not in mounts and "No such file" in r("ls /var/run/docker.sock /run/docker.sock")
            repo = Path(__file__).resolve().parent.parent
            assert str(repo) not in mounts and sorted(r("ls").split()) == sorted({k.split("/")[0] for k in FILES})
            assert "exit code 1" in r("grep -rl ANTHROPIC_API_KEY . /etc /home 2>/dev/null")
            limits = json.loads(docker("inspect", m.id).stdout)[0]["HostConfig"]
            assert (limits["Memory"], limits["PidsLimit"], limits["NanoCpus"], limits["NetworkMode"], limits["ReadonlyRootfs"],
                    limits["Privileged"]) == (256 * 2**20, 64, 10**9, "none", True, False)
        return "locked: read-only, uid 1000, no capabilities, no new privileges, no network, one bind mount, no socket, no key"

    def limits_group():
        with Machine() as m:
            m.run_command("cd logs")
            t = time.monotonic()
            out = m.run_command("rg first; while :; do :; done")
            assert out == nf("rg") + f"(stopped after {TIME_LIMIT} s)" and time.monotonic() - t < TIME_LIMIT + 5, out
            assert m.run_command("pwd") == f"{ROOT}/logs\n" and m.timeouts == 1  # goes on where it was
            assert [e["name"] for e in m.log] == ["rg"]  # logged before the stop, and not twice
            assert m.run_command("cat /dev/zero").endswith(f"(stopped after {TIME_LIMIT} s)")  # too much output
            out = m.run_command("x=$(head -c 200m /dev/zero | tr '\\0' a); y=$x$x$x; echo ${#y}")
            assert "600" not in out and m.run_command("echo ok") == "ok\n", out[-200:]  # out of memory, machine lives
            m.run_command("for i in {1..200}; do (read -t 2 < /dev/zero) & done; wait")
            assert m.run_command("echo ok") == "ok\n"
        return "limits: time, output, memory and processes; the next call works"

    def tidy(ids_before):
        left = set(docker("ps", "-aq", "--filter", "label=note-presence").stdout.split()) - ids_before
        assert not left, left

    before = set(docker("ps", "-aq", "--filter", "label=note-presence").stdout.split())
    assert image_id(), "no image: run with --build first"
    for c in CANDIDATES:  # "file" the noun can't be avoided (read_json's own argument); never as a command
        assert not re.search(rf"\b{c}\b" if c != "file" else r"`file`|\bfile (command|tool|utility)",
                             RUN_COMMAND_DOC + READ_JSON_DOC), c
    with ThreadPoolExecutor(5) as ex:
        for line in ex.map(lambda f, _: f(), (shell_group, state_group, installed_group, locked_group, limits_group), repeat(0)):
            print("  " + line)
    tidy(before)
    print("ok")


if __name__ == "__main__":
    if "--build" in sys.argv:
        build()
    if "--selfcheck" in sys.argv:
        selfcheck()
