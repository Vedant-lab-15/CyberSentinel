"""
Playbook Writer Agent: generates full IR playbook from TriageResult.
Uses Ollama via OpenAI-compatible API.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from openai import OpenAI
from models.schemas import TriageResult, Playbook, SeverityLevel
from agents.utils import extract_json, call_with_retry
from config import OLLAMA_BASE_URL, MODEL_NAME

client = OpenAI(base_url=f"{OLLAMA_BASE_URL}/v1", api_key="ollama")

PLAYBOOK_SYSTEM = """You are an incident response specialist. Output ONLY a JSON object — no prose, no fences.
Keep all string values under 30 words. Lists should have 2-4 items each."""

PLAYBOOK_PROMPT = """Generate a complete Incident Response playbook for the following triaged alert.

Triage Summary:
- Alert ID: {alert_id}
- Severity: {severity}
- Affected Systems: {affected_systems}
- Exploitability: {exploitability}
- Business Impact: {business_impact}
- Attack Techniques: {attack_techniques}
- CVE References: {cve_references}
- Recommendation: {recommendation}

Output a JSON object with this exact structure:
{{
  "alert_id": "{alert_id}",
  "title": "IR Playbook: <descriptive title>",
  "severity": "{severity}",
  "executive_summary": "2-3 sentence non-technical summary for leadership",
  "attack_chain": "Step-by-step description of how the attack unfolds",
  "containment_steps": [
    "Immediate action 1",
    "Immediate action 2",
    "Immediate action 3"
  ],
  "eradication_steps": [
    "Remove malware/persistence 1",
    "Patch/remediate 2"
  ],
  "recovery_steps": [
    "Restore from backup 1",
    "Verify integrity 2",
    "Resume operations 3"
  ],
  "lessons_learned": [
    "Process improvement 1",
    "Detection improvement 2"
  ]
}}"""


def _build_markdown(data: dict) -> str:
    return f"""# Incident Response Playbook
## {data['title']}

**Severity:** {data['severity']}
**Alert ID:** {data['alert_id']}

---

## Executive Summary

{data['executive_summary']}

---

## Attack Chain

{data['attack_chain']}

---

## Containment Steps

{chr(10).join(f"- {s}" for s in data['containment_steps'])}

---

## Eradication Steps

{chr(10).join(f"- {s}" for s in data['eradication_steps'])}

---

## Recovery Steps

{chr(10).join(f"- {s}" for s in data['recovery_steps'])}

---

## Lessons Learned

{chr(10).join(f"- {s}" for s in data['lessons_learned'])}
"""


def run_playbook_writer(triage: TriageResult) -> Playbook:
    prompt = PLAYBOOK_PROMPT.format(
        alert_id=triage.alert_id,
        severity=triage.severity.value,
        affected_systems=", ".join(triage.affected_systems),
        exploitability=triage.exploitability,
        business_impact=triage.business_impact,
        attack_techniques=", ".join(triage.attack_techniques) or "Unknown",
        cve_references=", ".join(triage.cve_references) or "None",
        recommendation=triage.recommendation,
    )

    raw = call_with_retry(
        client,
        model=MODEL_NAME,
        messages=[
            {"role": "system", "content": PLAYBOOK_SYSTEM},
            {"role": "user", "content": prompt},
        ],
        max_tokens=6144,
        json_mode=True,
    )

    data = extract_json(raw)
    markdown = _build_markdown(data)

    return Playbook(
        alert_id=data["alert_id"],
        title=data["title"],
        severity=SeverityLevel(data["severity"]),
        executive_summary=data["executive_summary"],
        attack_chain=data["attack_chain"],
        containment_steps=data["containment_steps"],
        eradication_steps=data["eradication_steps"],
        recovery_steps=data["recovery_steps"],
        lessons_learned=data["lessons_learned"],
        markdown=markdown,
    )
