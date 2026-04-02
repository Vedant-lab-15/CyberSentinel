"""
Triage Agent: chain-of-thought severity reasoning → structured TriageResult JSON.
Uses Ollama via OpenAI-compatible API.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import json
from openai import OpenAI
from models.schemas import Alert, ResearchResult, TriageResult, SeverityLevel, ReasoningStep
from agents.utils import extract_json, call_with_retry
from config import OLLAMA_BASE_URL, MODEL_NAME

client = OpenAI(base_url=f"{OLLAMA_BASE_URL}/v1", api_key="ollama")

TRIAGE_SYSTEM = """You are a SOC analyst. Output ONLY a JSON object — no prose, no fences.
All string field values must be under 20 words. Be terse and precise."""

TRIAGE_PROMPT = """Triage this security alert. Return a single JSON object.

Alert ID: {alert_id}
Alert: {alert_text}

Threat Intel: {research_summary}
Citations: {citations}

Required JSON structure (all fields mandatory, strings max 20 words each):
{{
  "alert_id": "{alert_id}",
  "severity": "Critical|High|Medium|Low",
  "affected_systems": ["system1", "system2"],
  "exploitability": "High|Medium|Low - one sentence reason",
  "business_impact": "one sentence impact",
  "attack_techniques": ["T1234"],
  "cve_references": ["CVE-XXXX-XXXX"],
  "reasoning_chain": [
    {{"step": "Step 1: Identify threat type", "reasoning": "one sentence"}},
    {{"step": "Step 2: Assess exploitability", "reasoning": "one sentence"}},
    {{"step": "Step 3: Determine affected systems", "reasoning": "one sentence"}},
    {{"step": "Step 4: Evaluate business impact", "reasoning": "one sentence"}},
    {{"step": "Step 5: Assign severity", "reasoning": "one sentence"}}
  ],
  "confidence": 0.85,
  "recommendation": "one sentence action"
}}"""


def _strip_fences(raw: str) -> str:
    # kept for backward compat — extract_json handles this more robustly
    raw = raw.strip()
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
    return raw.strip()


def run_triage(alert: Alert, research: ResearchResult) -> TriageResult:
    citations = [c["citation_id"] for c in research.chunks]

    prompt = TRIAGE_PROMPT.format(
        alert_id=alert.alert_id,
        alert_text=alert.raw_text,
        research_summary=research.summary,
        citations=", ".join(citations) if citations else "None available",
    )

    raw = call_with_retry(
        client,
        model=MODEL_NAME,
        messages=[
            {"role": "system", "content": TRIAGE_SYSTEM},
            {"role": "user", "content": prompt},
        ],
        max_tokens=4096,
        json_mode=True,
    )

    data = extract_json(raw)

    reasoning_chain = [
        ReasoningStep(step=s["step"], reasoning=s["reasoning"])
        for s in data.get("reasoning_chain", [])
    ]

    return TriageResult(
        alert_id=data["alert_id"],
        severity=SeverityLevel(data["severity"]),
        affected_systems=data.get("affected_systems", []),
        exploitability=data.get("exploitability", "Unknown"),
        business_impact=data.get("business_impact", ""),
        attack_techniques=data.get("attack_techniques", []),
        cve_references=data.get("cve_references", []),
        reasoning_chain=reasoning_chain,
        confidence=float(data.get("confidence", 0.5)),
        recommendation=data.get("recommendation", ""),
    )
