"""MITRE ATT&CK Enterprise techniques as a searchable vector store.

ATT&CK data © The MITRE Corporation, used under the ATT&CK Terms of Use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""
import json
import re
import urllib.request
from pathlib import Path

from langchain_core.documents import Document
from langchain_core.vectorstores import InMemoryVectorStore

from embeddings import FastEmbed

ATTACK_VERSION = "20.1"  # pinned so the index doesn't change under you; bump deliberately
ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json"
)
DATA = Path(__file__).parent / "data"
BUNDLE = DATA / f"enterprise-attack-{ATTACK_VERSION}.json"
INDEX = DATA / f"attack-index-{ATTACK_VERSION}.json"  # vectors + text, so later runs skip the ~1 min embed


def download_bundle() -> Path:
    if not BUNDLE.exists():
        DATA.mkdir(exist_ok=True)
        partial = BUNDLE.with_suffix(".part")
        with urllib.request.urlopen(ATTACK_URL, timeout=120) as resp:
            partial.write_bytes(resp.read())
        partial.rename(BUNDLE)  # a failed download never leaves a truncated bundle behind
    return BUNDLE


def clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text)          # (Citation: Some Report 2020)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)    # [Brute Force](https://...) -> Brute Force
    text = re.sub(r"<code>(.*?)</code>", r"\1", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def technique_docs(bundle: Path) -> list[Document]:
    docs = []
    for obj in json.loads(bundle.read_text())["objects"]:
        if obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = next(r["external_id"] for r in obj["external_references"] if r.get("source_name") == "mitre-attack")
        tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", [])]
        docs.append(Document(
            page_content=f"{tid} {obj['name']} (tactics: {', '.join(tactics)})\n{clean(obj.get('description', ''))}",
            metadata={
                "technique_id": tid,
                "name": obj["name"],
                "tactics": tactics,
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
            },
        ))
    return docs


def mitigation_index(bundle: Path) -> dict[str, list[dict]]:
    """technique ID -> its mitigations: a join of course-of-action objects and "mitigates" relationships.

    Exact lookup, no embeddings: the technique ID is already known (from search_mitre_attack), so this is a
    dict access, not retrieval. The relationship description is the useful part: how the mitigation applies
    to that technique, which the generic mitigation description doesn't say.
    """
    objects = json.loads(bundle.read_text())["objects"]
    live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]

    def attack_id(obj: dict) -> str | None:
        return next((r["external_id"] for r in obj.get("external_references", [])
                     if isinstance(r, dict) and r.get("source_name") == "mitre-attack"), None)

    ids = {o["id"]: attack_id(o) for o in live if o["type"] in ("attack-pattern", "course-of-action")}
    names = {o["id"]: o["name"] for o in live if o["type"] == "course-of-action"}
    index: dict[str, list[dict]] = {}
    for rel in live:
        if rel["type"] != "relationship" or rel.get("relationship_type") != "mitigates":
            continue
        mid, tid = ids.get(rel["source_ref"]), ids.get(rel["target_ref"])
        if not (mid and tid and rel["source_ref"] in names):  # skips revoked/deprecated ends
            continue
        index.setdefault(tid, []).append({
            "id": mid, "name": names[rel["source_ref"]],
            "how": clean(rel.get("description", "")),
            "url": f"https://attack.mitre.org/mitigations/{mid}/",
        })
    for ms in index.values():
        ms.sort(key=lambda m: m["id"])
    return index


def load_attack_store(embedding: FastEmbed | None = None) -> InMemoryVectorStore:
    embedding = embedding or FastEmbed()
    if INDEX.exists():
        return InMemoryVectorStore.load(str(INDEX), embedding)
    store = InMemoryVectorStore.from_documents(technique_docs(download_bundle()), embedding)
    store.dump(str(INDEX))
    return store


if __name__ == "__main__":
    store = load_attack_store()
    checks = {
        "brute force password guessing against accounts": "T1110",
        "active scanning wordlist probing of web server paths": "T1595.003",
        "ingress tool transfer: download a script with curl after login": "T1105",
        # protocol-free wording finds Valid Accounts; "...over SSH" returns only T1021.*
        "adversary logs in with a legitimate account using obtained credentials": "T1078",
    }
    for query, expected in checks.items():
        hits = store.similarity_search_with_score(query, k=3)
        print(f"{query!r}")
        for doc, score in hits:
            print(f"   {score:.3f}  {doc.metadata['technique_id']:<10} {doc.metadata['name']}")
        assert any(d.metadata["technique_id"].startswith(expected) for d, _ in hits), f"{expected} not in top 3"
    print(f"ok: {len(store.store)} techniques")
    index = mitigation_index(BUNDLE)
    assert {m["id"] for m in index["T1110.001"]} >= {"M1032", "M1036"}, index["T1110.001"]  # MFA, account lockout
    assert all(m["id"].startswith("M1") and m["how"] for ms in index.values() for m in ms)
    print(f"ok: mitigations for {len(index)} techniques, {sum(map(len, index.values()))} links")