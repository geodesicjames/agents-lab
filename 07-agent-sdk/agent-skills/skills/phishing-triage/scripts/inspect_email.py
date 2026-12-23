"""Extract the facts a phishing triage needs from one .eml file, as JSON. Standard library only, so it runs in the
Claude API's code execution container (no network, no installs) as well as locally.

Usage: python3 inspect_email.py message.eml [--org example.com]      (--selfcheck: built-in test, no file)
"""
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

URL = re.compile(r"https?://[^\s<>\"')]+", re.I)
RISKY_EXT = {".html", ".htm", ".js", ".exe", ".scr", ".iso", ".zip", ".docm", ".xlsm", ".lnk", ".vbs", ".hta"}


class Links(HTMLParser):
    """(shown text, href) for every <a> in an HTML body."""

    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(("".join(self._text).strip(), self._href))
            self._href = None


def domain(addr: str) -> str:
    return parseaddr(addr)[1].rpartition("@")[2].lower()


def host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def lookalike(d: str, org: str) -> bool:
    """A domain that resembles the org's without being it or a subdomain: examp1e.com (digit swaps), example-corp.com
    or example.net (cousin domains that contain the org's name)."""
    if not d or not org or d == org or d.endswith("." + org):
        return False
    norm = lambda s: s.translate(str.maketrans("015", "ols")).replace("-", "")
    base = org.split(".")[0]
    return norm(base) in norm(d) or base in d


def inspect(raw: bytes, org: str = "") -> dict:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    sender = domain(msg.get("From", ""))
    auth = " ".join(msg.get_all("Authentication-Results", []))
    results = {k: (m.group(1).lower() if (m := re.search(rf"\b{k}=(\w+)", auth, re.I)) else "none")
               for k in ("spf", "dkim", "dmarc")}
    links, texts, attachments = [], [], []
    for part in msg.walk():
        if part.is_attachment():
            data = part.get_payload(decode=True) or b""
            name = part.get_filename() or ""
            attachments.append({"name": name, "type": part.get_content_type(), "bytes": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(),
                                "risky_extension": any(name.lower().endswith(e) for e in RISKY_EXT)})
        elif part.get_content_type() == "text/html":
            p = Links()
            p.feed(part.get_content())
            for text, href in p.links:
                shown = URL.search(text)
                links.append({"text": text, "href": href, "host": host(href),
                              "text_host_mismatch": bool(shown) and host(shown.group(0)) != host(href)})
        elif part.get_content_type() == "text/plain":
            texts.append(part.get_content())
    for url in URL.findall("\n".join(texts)):
        if not any(link["href"] == url for link in links):
            links.append({"text": "", "href": url, "host": host(url), "text_host_mismatch": False})
    reply_to, return_path = domain(msg.get("Reply-To", "")), domain(msg.get("Return-Path", ""))
    hosts = sorted({link["host"] for link in links if link["host"]})
    return {
        "subject": msg.get("Subject", ""),
        "from": msg.get("From", ""), "from_domain": sender,
        "display_name": parseaddr(msg.get("From", ""))[0],
        "reply_to_domain": reply_to, "return_path_domain": return_path,
        "to": [a for _, a in getaddresses(msg.get_all("To", []))],
        "auth": results,
        "links": links, "link_hosts": hosts,
        "attachments": attachments,
        "signals": {  # facts, not a verdict: the skill decides what they add up to
            "reply_to_differs": bool(reply_to) and reply_to != sender,
            "return_path_differs": bool(return_path) and return_path != sender,
            "auth_failed": [k for k, v in results.items() if v in ("fail", "softfail", "none")],
            "lookalike_domains": sorted({d for d in [sender, reply_to, *hosts] if lookalike(d, org)}),
            "ip_literal_links": [h for h in hosts if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", h)],
            "link_text_mismatches": [link["href"] for link in links if link["text_host_mismatch"]],
            "risky_attachments": [a["name"] for a in attachments if a["risky_extension"]],
        },
    }


def selfcheck() -> None:
    raw = (b"From: \"IT Helpdesk\" <it@examp1e.com>\r\nReply-To: help@mailbox.example.net\r\nTo: a@example.com\r\n"
           b"Subject: Reset\r\nAuthentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\r\n"
           b"MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n"
           b"<a href=\"http://198.51.100.23/login\">https://portal.example.com</a>")
    s = inspect(raw, "example.com")["signals"]
    assert s["reply_to_differs"] and s["auth_failed"] == ["spf", "dkim", "dmarc"], s
    assert s["lookalike_domains"] == ["examp1e.com", "mailbox.example.net"] and s["ip_literal_links"] == ["198.51.100.23"], s
    assert s["link_text_mismatches"] == ["http://198.51.100.23/login"], s
    assert not lookalike("mail.example.com", "example.com") and not lookalike("other.org", "example.com")
    print("ok")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        selfcheck()
        sys.exit()
    org = sys.argv[sys.argv.index("--org") + 1] if "--org" in sys.argv else ""
    with open(sys.argv[1], "rb") as f:
        print(json.dumps(inspect(f.read(), org), indent=2))
