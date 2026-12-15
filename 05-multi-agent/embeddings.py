from pathlib import Path

from fastembed import TextEmbedding
from langchain_core.embeddings import Embeddings

CACHE_DIR = Path(__file__).parent / ".fastembed_cache"


class FastEmbed(Embeddings):
    """LangChain Embeddings over fastembed (ONNX, CPU, no torch)."""

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5"):
        # langchain-community's FastEmbedEmbeddings rejects fastembed>=0.10 (string version compare), hence this
        self._model = TextEmbedding(model_name, cache_dir=str(CACHE_DIR))

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [v.tolist() for v in self._model.embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        # query_embed, not embed: BGE embeds queries with an instruction prefix
        return next(self._model.query_embed(text)).tolist()


if __name__ == "__main__":
    import asyncio

    emb = FastEmbed()
    docs = emb.embed_documents(["brute force password guessing", "wordlist scanning of web paths"])
    q = emb.embed_query("guessing passwords")
    assert len(docs) == 2 and len(q) == len(docs[0]) == 384
    dot = lambda a, b: sum(x * y for x, y in zip(a, b))
    assert dot(q, docs[0]) > dot(q, docs[1]), "query should be closer to the matching text"
    assert asyncio.run(emb.aembed_query("x"))  # async comes free from the base class
    print("ok: dim", len(q))
    