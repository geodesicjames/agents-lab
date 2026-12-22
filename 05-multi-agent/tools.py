from langchain_core.tools import BaseTool, tool
from langchain_core.vectorstores import InMemoryVectorStore

import re

from attack import BUNDLE, load_attack_store, mitigation_index
from hybrid import HybridSearch

MIN_SCORE = 0.68  # shortcut: picked from ~6 test queries (right hits 0.70–0.80, wrong 0.56–0.65); re-check once you see real agent queries


def make_attack_tool(store: InMemoryVectorStore) -> BaseTool:
    hybrid = HybridSearch(store)  # builds the BM25 index once, not per call

    @tool
    def search_mitre_attack(query: str) -> str:
        """Look up MITRE ATT&CK techniques that match observed attacker behaviour.

        Use it to name what an attack IS (technique ID and tactic) once you know what happened,
        not to decide what to do about it (that is the runbook's job).

        Write the query as attacker behaviour in ATT&CK terms, not as raw log lines:
          good: "brute force password guessing against SSH accounts"
          bad:  "sshd Failed password for root from 203.0.113.45"
        Leave out network protocol names (SSH, RDP, HTTP), which pull results toward
        protocol-specific techniques:
          good: "adversary logs in with a legitimate account using obtained credentials"
          bad:  "use of valid accounts to log in remotely over SSH"
        Keep mechanism names that are ATT&CK terms themselves (sudo, cron, PowerShell):
          good: "adversary runs commands as root via sudo"
        Search once per distinct behaviour. If nothing comes back, or the results don't fit,
        rephrase with different ATT&CK wording before concluding there is no match.
        Search for any technique before naming it in your answer, even one you think fits.
        To check a technique you already have in mind, search its ID ("T1078") or exact name ("Valid Accounts").
        """
        hits = hybrid.search(query, k=3, min_score=MIN_SCORE)
        if not hits:
            return f"No ATT&CK technique scored above {MIN_SCORE} for {query!r}. Rephrase as attacker behaviour."
        return "\n\n".join(
            f"{d.metadata['technique_id']} {d.metadata['name']} "
            f"[tactics: {', '.join(d.metadata['tactics'])}] ({'exact match' if s is None else f'score {s:.2f}'})\n"
            f"{d.page_content.split(chr(10), 1)[-1][:500]}\n"
            f"Source: {d.metadata['url']}"
            for d, s in hits
        )

    return search_mitre_attack


TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")


def make_mitigations_tool(index: dict[str, list[dict]] | None = None) -> BaseTool:
    index = mitigation_index(BUNDLE) if index is None else index

    @tool
    def mitigations_for(technique_id: str) -> str:
        """List MITRE ATT&CK mitigations for one technique you already mapped, e.g. "T1110.001".

        Exact lookup by ID, not a search: call it once per technique ID that search_mitre_attack returned
        and you mapped. Each result says how that mitigation applies to this technique; use them to
        suggest how to prevent the same attack next time.
        """
        tid = technique_id.strip().upper()
        if not TECHNIQUE.fullmatch(tid):
            return f"{technique_id!r} is not a technique ID. Pass one ID like T1110 or T1110.001."
        found, ms = tid, index.get(tid)
        if not ms and "." in tid:  # some sub-techniques have no own entries; the parent's still apply
            found, ms = tid.split(".")[0], index.get(tid.split(".")[0])
        if not ms:
            return f"ATT&CK lists no mitigations for {tid}."
        head = f"Mitigations for {tid}" + (f" (none of its own; these are for its parent {found})" if found != tid else "")
        return head + ":\n\n" + "\n\n".join(
            f"{m['id']} {m['name']}\n{m['how'][:400]}\nSource: {m['url']}" for m in ms)

    return mitigations_for


if __name__ == "__main__":
    import asyncio

    search = make_attack_tool(load_attack_store())
    good = search.invoke({"query": "brute force password guessing against SSH accounts"})
    print(good[:600], "\n...")
    assert good.startswith("T1110"), good[:80]
    raw = search.invoke({"query": "sshd Failed password for root from 203.0.113.45 port 51234"})
    assert raw.startswith("No ATT&CK technique"), raw[:80]
    assert asyncio.run(search.ainvoke({"query": "wordlist scanning of web server paths"})).startswith("T1595.003")
    assert "(exact match)" in search.invoke({"query": "T1078"})
    fake = make_mitigations_tool({"T1110": [{"id": "M1032", "name": "MFA", "how": "use MFA", "url": "u"}]})
    assert fake.invoke({"technique_id": "t1110.001"}).startswith("Mitigations for T1110.001 (none of its own")
    assert "no mitigations" in fake.invoke({"technique_id": "T1595"})
    assert "not a technique ID" in fake.invoke({"technique_id": "brute force"})
    real = make_mitigations_tool().invoke({"technique_id": "T1110.001"})
    assert real.startswith("Mitigations for T1110.001:") and "M1032 Multi-factor Authentication" in real, real[:200]
    print("ok")