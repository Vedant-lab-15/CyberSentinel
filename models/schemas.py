from pydantic import BaseModel, Field
from typing import Optional, List
from enum import Enum
from datetime import datetime, timezone


class SeverityLevel(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Alert(BaseModel):
    alert_id: str = Field(..., description="Unique alert identifier")
    raw_text: str = Field(..., description="Raw alert description or log snippet")
    source: Optional[str] = Field(None, description="Alert source system")
    timestamp: Optional[str] = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CVEChunk(BaseModel):
    cve_id: str
    description: str
    cvss_score: Optional[float] = None
    source: str = "NVD"


class AttackTechniqueChunk(BaseModel):
    technique_id: str
    name: str
    description: str
    source: str = "MITRE ATT&CK"


class ResearchResult(BaseModel):
    query: str
    chunks: List[dict] = Field(default_factory=list, description="Top-5 retrieved chunks with citations")
    summary: str = Field(..., description="LLM summary grounded in retrieved chunks only")


class ReasoningStep(BaseModel):
    step: str
    reasoning: str


class TriageResult(BaseModel):
    alert_id: str
    severity: SeverityLevel
    affected_systems: List[str]
    exploitability: str = Field(..., description="High/Medium/Low with justification")
    business_impact: str
    attack_techniques: List[str] = Field(default_factory=list, description="MITRE ATT&CK technique IDs")
    cve_references: List[str] = Field(default_factory=list, description="CVE IDs from RAG only")
    reasoning_chain: List[ReasoningStep]
    confidence: float = Field(..., ge=0.0, le=1.0)
    recommendation: str


class PlaybookSection(BaseModel):
    title: str
    content: str


class Playbook(BaseModel):
    alert_id: str
    title: str
    severity: SeverityLevel
    executive_summary: str
    attack_chain: str
    containment_steps: List[str]
    eradication_steps: List[str]
    recovery_steps: List[str]
    lessons_learned: List[str]
    markdown: str = Field(..., description="Full playbook as Markdown string")


class PipelineOutput(BaseModel):
    alert: Alert
    research: ResearchResult
    triage: TriageResult
    playbook: Playbook
