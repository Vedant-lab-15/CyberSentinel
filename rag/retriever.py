"""ChromaDB retriever — returns top-5 chunks with source citations."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from rag.ingest import get_chroma_collection
from typing import List, Dict


_collection = None


def get_collection():
    global _collection
    if _collection is None:
        _collection = get_chroma_collection()
    return _collection


def retrieve(query: str, n_results: int = 5) -> List[Dict]:
    """
    Query ChromaDB and return top-n chunks with citations.
    Each result: {text, source, citation_id, distance}
    """
    collection = get_collection()
    if collection.count() == 0:
        return []

    results = collection.query(
        query_texts=[query],
        n_results=min(n_results, collection.count()),
        include=["documents", "metadatas", "distances"],
    )

    chunks = []
    for doc, meta, dist in zip(
        results["documents"][0],
        results["metadatas"][0],
        results["distances"][0],
    ):
        citation_id = meta.get("cve_id") or meta.get("technique_id") or "UNKNOWN"
        chunks.append({
            "text": doc,
            "source": meta.get("source", "Unknown"),
            "citation_id": citation_id,
            "relevance_score": round(1 - dist, 4),
        })

    return chunks
