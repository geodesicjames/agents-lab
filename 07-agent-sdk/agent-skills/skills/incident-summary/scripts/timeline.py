"""Every log line that names one of the given IPs, in time order, plus per-IP counts, as JSON. Exact lines, so a
summary can quote them verbatim. Standard library only (runs in the Claude API's code execution container too).

Usage: python3 timeline.py app.log 198.51.100.7 [more IPs]      (--selfcheck: built-in test, no file)
Lines look like: 2026-11-24T03:05:55Z host=db01 sshd[4122]: Accepted password for postgres from 198.51.100.7 ...
"""
import json
import re
import sys
from collections import Counter

LINE = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) host=(?P<host>\S+) (?P<proc>[\w.-]+)")


def timeline(lines: list[str], ips: list[str]) -> dict:
    words = {ip: re.compile(rf"(?<![\d.]){re.escape(ip)}(?![\d.])") for ip in ips}  # 10.0.4.1 doesn't match 10.0.4.12
    events = []
    for n, line in enumerate(lines, 1):
        hit = [ip for ip, w in words.items() if w.search(line)]
        if hit and (m := LINE.match(line)):
            events.append({"line_no": n, "ts": m["ts"], "host": m["host"], "process": m["proc"].split("[")[0],
                           "ips": hit, "line": line.rstrip("\n")})
    events.sort(key=lambda e: (e["ts"], e["line_no"]))
    per_ip = {ip: {"lines": sum(ip in e["ips"] for e in events),
                   "hosts": sorted({e["host"] for e in events if ip in e["ips"]}),
                   "first": next((e["ts"] for e in events if ip in e["ips"]), None),
                   "last": next((e["ts"] for e in reversed(events) if ip in e["ips"]), None),
                   "by_process": dict(Counter(e["process"] for e in events if ip in e["ips"]))} for ip in ips}
    return {"ips": per_ip, "events": events}


def selfcheck() -> None:
    log = ["2026-11-24T03:05:55Z host=db01 sshd[4122]: Accepted password for postgres from 198.51.100.7 port 1 ssh2",
           "2026-11-24T03:02:17Z host=db01 sshd[4101]: Failed password for postgres from 198.51.100.7 port 2 ssh2",
           "2026-11-24T09:15:00Z host=web01 sshd[5000]: Accepted publickey for deploy from 10.0.4.12 port 3 ssh2"]
    t = timeline(log, ["198.51.100.7", "10.0.4.1"])
    assert [e["ts"] for e in t["events"]] == ["2026-11-24T03:02:17Z", "2026-11-24T03:05:55Z"]  # sorted, no 10.0.4.12
    assert t["ips"]["198.51.100.7"]["by_process"] == {"sshd": 2} and t["ips"]["10.0.4.1"]["lines"] == 0
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
        sys.exit()
    with open(sys.argv[1]) as f:
        print(json.dumps(timeline(f.readlines(), sys.argv[2:]), indent=2))
