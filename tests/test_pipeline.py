"""
pytest test suite for CyberSentinel agents and pipeline.
Uses mocked LLM responses — no Ollama instance needed for unit tests.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import json
import pytest
from unittest.mock import patch, MagicMock

from models.schemas import (
    Alert, ResearchResult, TriageResult, Playbook,
    SeverityLevel, ReasoningStep, PipelineOutput,
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _openai_response(text: str) -> MagicMock:
    """Build a minimal mock that looks like an openai ChatCompletion response."""
    msg = MagicMock()
    msg.content = text
    choice = MagicMock()
    choice.message = msg
    resp = MagicMock()
    resp.choices = [choice]
    return resp


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def sample_alert():
    return Alert(
        alert_id="TEST-001",
        raw_text="SQL injection detected against /login endpoint. UNION SELECT payloads observed.",
        source="WAF",
    )


@pytest.fixture
def sample_research():
    return ResearchResult(
        query="SQL injection detected",
        chunks=[
            {"text": "CVE ID: CVE-2024-1234\nSQL injection vulnerability", "source": "NVD",
             "citation_id": "CVE-2024-1234", "relevance_score": 0.92},
            {"text": "ATT&CK Technique: T1190 - Exploit Public-Facing Application", "source": "MITRE ATT&CK",
             "citation_id": "T1190", "relevance_score": 0.88},
        ],
        summary="This alert matches CVE-2024-1234 [CVE-2024-1234] and ATT&CK technique T1190 [T1190].",
    )


@pytest.fixture
def sample_triage():
    return TriageResult(
        alert_id="TEST-001",
        severity=SeverityLevel.CRITICAL,
        affected_systems=["web application", "database"],
        exploitability="High - unauthenticated remote exploitation possible",
        business_impact="Full database compromise, potential data breach",
        attack_techniques=["T1190"],
        cve_references=["CVE-2024-1234"],
        reasoning_chain=[
            ReasoningStep(step="Step 1: Identify threat type", reasoning="SQL injection patterns detected in WAF logs"),
            ReasoningStep(step="Step 2: Assess exploitability", reasoning="UNION SELECT indicates active exploitation attempt"),
            ReasoningStep(step="Step 3: Determine affected systems", reasoning="Web app and backend database at risk"),
            ReasoningStep(step="Step 4: Evaluate business impact", reasoning="Database exposure could lead to data breach"),
            ReasoningStep(step="Step 5: Assign severity", reasoning="Critical due to direct database access risk"),
        ],
        confidence=0.92,
        recommendation="Immediately block source IP and review database query logs",
    )


@pytest.fixture
def sample_playbook(sample_triage):
    return Playbook(
        alert_id="TEST-001",
        title="IR Playbook: SQL Injection Attack on Web Application",
        severity=SeverityLevel.CRITICAL,
        executive_summary="A SQL injection attack was detected targeting the login endpoint.",
        attack_chain="Attacker sends malicious SQL payloads → WAF detects UNION SELECT → Database queries manipulated",
        containment_steps=["Block source IP at firewall", "Take affected endpoint offline", "Preserve WAF logs"],
        eradication_steps=["Patch SQL injection vulnerability", "Review all database queries for parameterization"],
        recovery_steps=["Restore from clean backup", "Verify database integrity", "Re-enable endpoint with WAF rules"],
        lessons_learned=["Implement parameterized queries", "Add SQL injection detection to CI/CD pipeline"],
        markdown="# IR Playbook\n## SQL Injection\n...",
    )


# ── Schema Validation Tests ───────────────────────────────────────────────────

class TestSchemas:
    def test_alert_schema(self, sample_alert):
        assert sample_alert.alert_id == "TEST-001"
        assert sample_alert.raw_text != ""

    def test_triage_result_severity_enum(self, sample_triage):
        assert sample_triage.severity == SeverityLevel.CRITICAL
        assert sample_triage.severity.value == "Critical"

    def test_triage_confidence_bounds(self, sample_triage):
        assert 0.0 <= sample_triage.confidence <= 1.0

    def test_triage_reasoning_chain_not_empty(self, sample_triage):
        assert len(sample_triage.reasoning_chain) == 5
        for step in sample_triage.reasoning_chain:
            assert step.step
            assert step.reasoning

    def test_playbook_all_sections_present(self, sample_playbook):
        assert sample_playbook.executive_summary
        assert sample_playbook.attack_chain
        assert len(sample_playbook.containment_steps) >= 2
        assert len(sample_playbook.eradication_steps) >= 1
        assert len(sample_playbook.recovery_steps) >= 2
        assert len(sample_playbook.lessons_learned) >= 1
        assert sample_playbook.markdown

    def test_pipeline_output_schema(self, sample_alert, sample_research, sample_triage, sample_playbook):
        output = PipelineOutput(
            alert=sample_alert,
            research=sample_research,
            triage=sample_triage,
            playbook=sample_playbook,
        )
        assert output.alert.alert_id == "TEST-001"
        assert output.triage.severity == SeverityLevel.CRITICAL


# ── RAG Retriever Tests ───────────────────────────────────────────────────────

class TestRetriever:
    def test_retrieve_returns_list(self):
        from rag.retriever import retrieve
        with patch("rag.retriever.get_collection") as mock_col:
            mock_collection = MagicMock()
            mock_collection.count.return_value = 5
            mock_collection.query.return_value = {
                "documents": [["CVE ID: CVE-2024-1234\nSQL injection vulnerability"]],
                "metadatas": [[{"source": "NVD", "cve_id": "CVE-2024-1234"}]],
                "distances": [[0.1]],
            }
            mock_col.return_value = mock_collection
            results = retrieve("SQL injection", n_results=1)
            assert isinstance(results, list)
            assert results[0]["citation_id"] == "CVE-2024-1234"
            assert results[0]["relevance_score"] == 0.9

    def test_retrieve_empty_collection(self):
        from rag.retriever import retrieve
        with patch("rag.retriever.get_collection") as mock_col:
            mock_collection = MagicMock()
            mock_collection.count.return_value = 0
            mock_col.return_value = mock_collection
            results = retrieve("anything")
            assert results == []


# ── Agent Unit Tests (mocked Ollama via openai client) ────────────────────────

class TestResearcherAgent:
    def test_researcher_returns_valid_schema(self, sample_alert):
        from agents.researcher import run_researcher
        with patch("agents.researcher.retrieve") as mock_retrieve, \
             patch("agents.researcher.call_with_retry") as mock_call:
            mock_retrieve.return_value = [
                {"text": "CVE-2024-1234 SQL injection", "source": "NVD",
                 "citation_id": "CVE-2024-1234", "relevance_score": 0.9}
            ]
            mock_call.return_value = "This matches CVE-2024-1234 [CVE-2024-1234] and T1190 [T1190]."
            result = run_researcher(sample_alert.raw_text)

        assert isinstance(result, ResearchResult)
        assert result.query == sample_alert.raw_text
        assert len(result.chunks) == 1
        assert "CVE-2024-1234" in result.summary

    def test_researcher_no_chunks_fallback(self, sample_alert):
        from agents.researcher import run_researcher
        with patch("agents.researcher.retrieve") as mock_retrieve:
            mock_retrieve.return_value = []
            result = run_researcher(sample_alert.raw_text)
        assert "No relevant" in result.summary


class TestTriageAgent:
    def test_triage_returns_valid_schema(self, sample_alert, sample_research):
        from agents.triage import run_triage
        triage_json = {
            "alert_id": "TEST-001",
            "severity": "Critical",
            "affected_systems": ["web application", "database"],
            "exploitability": "High - direct exploitation",
            "business_impact": "Full database compromise",
            "attack_techniques": ["T1190"],
            "cve_references": ["CVE-2024-1234"],
            "reasoning_chain": [
                {"step": "Step 1: Identify threat type", "reasoning": "SQL injection detected"},
                {"step": "Step 2: Assess exploitability", "reasoning": "Active exploitation"},
                {"step": "Step 3: Determine affected systems", "reasoning": "Web and DB"},
                {"step": "Step 4: Evaluate business impact", "reasoning": "Data breach risk"},
                {"step": "Step 5: Assign severity", "reasoning": "Critical"},
            ],
            "confidence": 0.9,
            "recommendation": "Block IP immediately",
        }
        with patch("agents.triage.call_with_retry") as mock_call:
            mock_call.return_value = json.dumps(triage_json)
            result = run_triage(sample_alert, sample_research)

        assert isinstance(result, TriageResult)
        assert result.severity == SeverityLevel.CRITICAL
        assert len(result.reasoning_chain) == 5
        assert result.confidence == 0.9

    def test_triage_severity_values(self):
        for sev in ["Critical", "High", "Medium", "Low"]:
            assert SeverityLevel(sev).value == sev

    def test_triage_strips_markdown_fences(self, sample_alert, sample_research):
        from agents.triage import run_triage
        triage_json = {
            "alert_id": "TEST-001", "severity": "High",
            "affected_systems": ["web"], "exploitability": "Medium",
            "business_impact": "Moderate", "attack_techniques": [],
            "cve_references": [],
            "reasoning_chain": [
                {"step": "Step 1: Identify threat type", "reasoning": "test"},
                {"step": "Step 2: Assess exploitability", "reasoning": "test"},
                {"step": "Step 3: Determine affected systems", "reasoning": "test"},
                {"step": "Step 4: Evaluate business impact", "reasoning": "test"},
                {"step": "Step 5: Assign severity", "reasoning": "test"},
            ],
            "confidence": 0.7, "recommendation": "Monitor",
        }
        fenced = f"```json\n{json.dumps(triage_json)}\n```"
        with patch("agents.triage.call_with_retry") as mock_call:
            mock_call.return_value = fenced
            result = run_triage(sample_alert, sample_research)
        assert result.severity == SeverityLevel.HIGH


class TestPlaybookWriter:
    def test_playbook_returns_valid_schema(self, sample_triage):
        from agents.playbook_writer import run_playbook_writer
        playbook_json = {
            "alert_id": "TEST-001",
            "title": "IR Playbook: SQL Injection",
            "severity": "Critical",
            "executive_summary": "SQL injection attack detected on web application login endpoint.",
            "attack_chain": "Attacker sends UNION SELECT payloads → database exposed",
            "containment_steps": ["Block source IP", "Take endpoint offline"],
            "eradication_steps": ["Patch vulnerability", "Review query parameterization"],
            "recovery_steps": ["Restore from backup", "Verify integrity", "Re-enable endpoint"],
            "lessons_learned": ["Use parameterized queries", "Add WAF rules"],
        }
        with patch("agents.playbook_writer.call_with_retry") as mock_call:
            mock_call.return_value = json.dumps(playbook_json)
            result = run_playbook_writer(sample_triage)

        assert isinstance(result, Playbook)
        assert result.severity == SeverityLevel.CRITICAL
        assert len(result.containment_steps) >= 2
        assert "# Incident Response Playbook" in result.markdown


# ── Eval Harness Tests ────────────────────────────────────────────────────────

class TestEvalHarness:
    def test_severity_accuracy_exact(self):
        from eval.harness import severity_accuracy
        assert severity_accuracy("Critical", "Critical") == 1.0

    def test_severity_accuracy_adjacent(self):
        from eval.harness import severity_accuracy
        assert severity_accuracy("High", "Critical") == 0.5
        assert severity_accuracy("Critical", "High") == 0.5

    def test_severity_accuracy_far(self):
        from eval.harness import severity_accuracy
        assert severity_accuracy("Low", "Critical") == 0.0

    def test_reasoning_faithfulness_full(self, sample_triage):
        from eval.harness import reasoning_faithfulness
        score = reasoning_faithfulness(sample_triage)
        assert score >= 0.8

    def test_reasoning_faithfulness_empty(self):
        from eval.harness import reasoning_faithfulness
        triage = TriageResult(
            alert_id="X", severity=SeverityLevel.LOW,
            affected_systems=[], exploitability="Low",
            business_impact="Minimal", reasoning_chain=[],
            confidence=0.5, recommendation="Monitor",
        )
        assert reasoning_faithfulness(triage) == 0.0

    def test_playbook_completeness_full(self, sample_playbook):
        from eval.harness import playbook_completeness
        score = playbook_completeness(sample_playbook)
        assert score >= 0.9


# ── Utils Tests ───────────────────────────────────────────────────────────────

class TestUtils:
    def test_extract_json_plain(self):
        from agents.utils import extract_json
        data = extract_json('{"key": "value"}')
        assert data["key"] == "value"

    def test_extract_json_fenced(self):
        from agents.utils import extract_json
        data = extract_json('```json\n{"key": "value"}\n```')
        assert data["key"] == "value"

    def test_extract_json_embedded_in_prose(self):
        from agents.utils import extract_json
        data = extract_json('Here is the result: {"key": "value"} as requested.')
        assert data["key"] == "value"

    def test_extract_json_raises_on_garbage(self):
        from agents.utils import extract_json
        with pytest.raises(ValueError):
            extract_json("This is just plain text with no JSON at all.")

    def test_extract_json_truncated_output(self):
        from agents.utils import extract_json
        # Simulate what Llama does when it hits max_tokens mid-JSON
        truncated = '{"alert_id": "X", "severity": "High", "affected_systems": ["web"], "exploitability": "High - attacker can'
        data = extract_json(truncated)
        assert data["severity"] == "High"
        assert data["alert_id"] == "X"

    def test_call_with_retry_success(self):
        from agents.utils import call_with_retry
        mock_client = MagicMock()
        mock_resp = _openai_response("hello")
        mock_client.chat.completions.create.return_value = mock_resp
        result = call_with_retry(mock_client, "llama3", [{"role": "user", "content": "hi"}], 100)
        assert result == "hello"
        assert mock_client.chat.completions.create.call_count == 1

    def test_call_with_retry_json_mode(self):
        from agents.utils import call_with_retry
        mock_client = MagicMock()
        mock_resp = _openai_response('{"key": "value"}')
        mock_client.chat.completions.create.return_value = mock_resp
        result = call_with_retry(mock_client, "llama3", [], 100, json_mode=True)
        assert result == '{"key": "value"}'
        call_kwargs = mock_client.chat.completions.create.call_args[1]
        assert call_kwargs["response_format"] == {"type": "json_object"}

    def test_call_with_retry_retries_on_failure(self):
        from agents.utils import call_with_retry
        mock_client = MagicMock()
        mock_resp = _openai_response("ok")
        mock_client.chat.completions.create.side_effect = [Exception("timeout"), mock_resp]
        with patch("agents.utils.time.sleep"):  # skip actual sleep
            result = call_with_retry(mock_client, "llama3", [], 100, retries=1)
        assert result == "ok"
        assert mock_client.chat.completions.create.call_count == 2


# ── API Tests ─────────────────────────────────────────────────────────────────

class TestAPI:
    def test_health_endpoint(self):
        from fastapi.testclient import TestClient
        with patch("api.main.run_ingestion"):
            from api.main import app
            client = TestClient(app)
            resp = client.get("/health")
            assert resp.status_code == 200
            assert resp.json()["status"] == "ok"

    def test_alert_endpoint_error_handling(self):
        from fastapi.testclient import TestClient
        with patch("api.main.run_ingestion"), \
             patch("api.main.run_pipeline") as mock_pipeline:
            mock_pipeline.side_effect = Exception("Ollama unavailable")
            from api.main import app
            client = TestClient(app)
            resp = client.post("/alert", json={"raw_text": "test alert"})
            assert resp.status_code == 500

    def test_samples_endpoint(self):
        from fastapi.testclient import TestClient
        with patch("api.main.run_ingestion"):
            from api.main import app
            client = TestClient(app)
            resp = client.get("/alerts/samples")
            assert resp.status_code == 200
            assert len(resp.json()) == 5
