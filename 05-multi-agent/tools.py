from langchain_core.tools import BaseTool, tool
from langchain_core.vectorstores import InMemoryVectorStore

from attack import load_attack_store

MIN_SCORE = 0.68  # shortcut: picked from ~6 test queries (right hits 0.70–0.80, wrong 0.56–0.65); re-check once you see real agent queries


def make_attack_tool(store: InMemoryVectorStore) -> BaseTool:
    @tool
    def search_mitre_attack(query: str) -> str:
        """Look up MITRE ATT&CK techniques that match observed attacker behaviour.

        Use it to name what an attack IS (technique ID and tactic) once you know what happened,
        not to decide what to do about it (that is the runbook's job).

        Write the query as attacker behaviour in ATT&CK terms, not as raw log lines:
          good: "brute force password guessing against SSH accounts"
          bad:  "sshd Failed password for root from 203.0.113.45"
        Describe the behaviour without protocol or product names, which pull results toward
        protocol-specific techniques:
          good: "adversary logs in with a legitimate account using obtained credentials"
          bad:  "use of valid accounts to log in remotely over SSH"
        Search once per distinct behaviour. If nothing comes back, or the results don't fit,
        rephrase with different ATT&CK wording before concluding there is no match.
        Search for any technique before naming it in your answer, even one you think fits.
        """
        hits = [(d, s) for d, s in store.similarity_search_with_score(query, k=3) if s >= MIN_SCORE]
        if not hits:
            return f"No ATT&CK technique scored above {MIN_SCORE} for {query!r}. Rephrase as attacker behaviour."
        return "\n\n".join(
            f"{d.metadata['technique_id']} {d.metadata['name']} "
            f"[tactics: {', '.join(d.metadata['tactics'])}] (score {s:.2f})\n"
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
    print("ok")