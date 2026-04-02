"""
Researcher Agent: RAG over CVE/ATT&CK corpus.
Answers 'what is this threat?' with cited sources only.
Uses Ollama via OpenAI-compatible API.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from openai import OpenAI
from rag.retriever import retrieve
from models.schemas import ResearchResult
from agents.utils import call_with_retry
from config import OLLAMA_BASE_URL, MODEL_NAME

client = OpenAI(base_url=f"{OLLAMA_BASE_URL}/v1", api_key="ollama")

RESEARCHER_SYSTEM = """You are a cybersecurity threat intelligence researcher.
You MUST only reference CVE IDs and ATT&CK technique IDs that appear in the provided context chunks.
NEVER invent or hallucinate CVE numbers or technique IDs.
Always cite your sources using the format [CVE-XXXX-XXXX] or [TXXXX.XXX].
Be concise and factual."""

RESEARCHER_PROMPT = """Based ONLY on the following threat intelligence chunks, answer the query.

Query: {query}

Retrieved Context:
{context}

Provide a concise threat summary. Only reference IDs that appear in the context above."""


def run_researcher(alert_text: str) -> ResearchResult:
    chunks = retrieve(alert_text, n_results=5)

    if not chunks:
        return ResearchResult(
            query=alert_text,
            chunks=[],
            summary="No relevant threat intelligence found in the knowledge base for this alert.",
        )

    context_str = "\n\n".join(
        f"[{c['citation_id']}] ({c['source']}, relevance={c['relevance_score']})\n{c['text']}"
        for c in chunks
    )

    prompt = RESEARCHER_PROMPT.format(query=alert_text, context=context_str)

    response = call_with_retry(
        client,
        model=MODEL_NAME,
        messages=[
            {"role": "system", "content": RESEARCHER_SYSTEM},
            {"role": "user", "content": prompt},
        ],
        max_tokens=1024,
    )

    return ResearchResult(
        query=alert_text,
        chunks=chunks,
        summary=response,
    )
