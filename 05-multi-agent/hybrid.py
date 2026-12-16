"""Hybrid search over the ATT&CK store: vector + BM25 ranks fused with RRF, plus exact ID/name lookup.

Vector search misses keywords (IDs, "sudo"); BM25 misses meaning. Reciprocal rank fusion (RRF) combines
their rankings without comparing their scores, which are on different scales. Cosine similarity
stays the relevance floor, so a query that matches nothing well still returns nothing.
"""
import math
import re
from collections import Counter

from langchain_core.documents import Document
from langchain_core.vectorstores import InMemoryVectorStore

TOKEN = re.compile(r"t\d{4}(?:\.\d{3})?|[a-z0-9]+")  # keeps "t1110.001" as one token
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
RRF_K = 60        # standard RRF constant: damps the gap between rank 1 and rank 2
CANDIDATES = 50   # how deep into each ranking fusion looks


def tokenize(text: str) -> list[str]:
    return TOKEN.findall(text.lower())


class BM25:
    def __init__(self, texts: list[str], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.tfs = [Counter(tokenize(t)) for t in texts]
        self.lens = [sum(tf.values()) for tf in self.tfs]
        self.avg_len = sum(self.lens) / len(self.lens)
        n = len(texts)
        df = Counter(term for tf in self.tfs for term in tf)
        self.idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}  # never negative

    def rank(self, query: str, k: int) -> list[int]:
        """Indexes of the k best-scoring texts, best first; texts sharing no term are left out."""
        terms = set(tokenize(query))
        scores = {}
        for i, tf in enumerate(self.tfs):
            norm = self.k1 * (1 - self.b + self.b * self.lens[i] / self.avg_len)
            s = sum(self.idf[t] * tf[t] * (self.k1 + 1) / (tf[t] + norm) for t in terms if t in tf)
            if s:
                scores[i] = s
        return sorted(scores, key=scores.get, reverse=True)[:k]


class HybridSearch:
    # shortcut: scores every document per query, fine for ~700 techniques; for a big corpus use the
    # vector DB's own hybrid search (pgvector + tsvector, Qdrant sparse vectors)
    def __init__(self, store: InMemoryVectorStore):
        self.store = store
        self.docs = [Document(page_content=r["text"], metadata=r["metadata"]) for r in store.store.values()]
        self.bm25 = BM25([d.page_content for d in self.docs])
        self.by_id = {d.metadata["technique_id"]: d for d in self.docs}

    def lookup(self, query: str) -> list[str]:
        """Technique IDs named in the query, or the technique whose name is exactly the query."""
        ids = [t for t in TECHNIQUE_ID.findall(query) if t in self.by_id]
        name = query.strip().lower()
        return ids + [d.metadata["technique_id"] for d in self.docs if d.metadata["name"].lower() == name]

    def search(self, query: str, k: int, min_score: float) -> list[tuple[Document, float | None]]:
        """Top k as (doc, cosine); cosine is None for exact lookups, which skip the min_score floor."""
        exact = list(dict.fromkeys(self.lookup(query)))
        by_vector = self.store.similarity_search_with_score(query, k=len(self.docs))
        cosine = {d.metadata["technique_id"]: s for d, s in by_vector}
        rankings = [
            [d.metadata["technique_id"] for d, _ in by_vector[:CANDIDATES]],
            [self.docs[i].metadata["technique_id"] for i in self.bm25.rank(query, CANDIDATES)],
        ]
        fused = Counter()
        for ranking in rankings:
            for rank, tid in enumerate(ranking):
                fused[tid] += 1 / (RRF_K + rank)
        ranked = [tid for tid, _ in fused.most_common() if cosine[tid] >= min_score and tid not in exact]
        return ([(self.by_id[t], None) for t in exact] + [(self.by_id[t], cosine[t]) for t in ranked])[:k]


if __name__ == "__main__":
    from attack import load_attack_store

    bm = BM25(["sudo caching lets users run commands as root", "prompt for elevated execution on macOS"])
    assert bm.rank("sudo root", 2) == [0] and bm.rank("windows", 2) == []

    hybrid = HybridSearch(load_attack_store())
    top = lambda q: [d.metadata["technique_id"] for d, _ in hybrid.search(q, k=3, min_score=0.68)]
    checks = {  # query -> expected FIRST hit; each was wrong with vector search alone
        "adversary executes commands with elevated privileges via sudo": "T1548.003",  # vector: T1548.004 (macOS)
        "valid accounts": "T1078",          # vector: below the floor; BM25: T1087
        "T1078": "T1078",                   # vector: unrelated techniques
    }
    for query, expected in checks.items():
        got = top(query)
        print(f"{query!r}: {got}")
        assert got and got[0] == expected, f"expected {expected} first"
    assert top("sshd Failed password for root from 203.0.113.45 port 51234") == [], "raw log lines must still miss"
    assert top("brute force password guessing against SSH accounts")[0].startswith("T1110")
    print("ok")
