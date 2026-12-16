from langchain_core.tools import BaseTool, tool
from langchain_core.vectorstores import InMemoryVectorStore

from attack import load_attack_store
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
    print("ok")