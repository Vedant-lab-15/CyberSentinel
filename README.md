# CyberSentinel 🛡️

> An AI-powered Security Operations agent that triages alerts, explains attack chains, and auto-generates incident response playbooks — running fully offline with Ollama.

![Python](https://img.shields.io/badge/Python-3.11+-3776ab?logo=python&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-multi--agent-green)
![Ollama](https://img.shields.io/badge/LLM-Ollama%20%28local%29-black?logo=ollama)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi)
![Streamlit](https://img.shields.io/badge/UI-Streamlit-ff4b4b?logo=streamlit)
![License](https://img.shields.io/badge/license-MIT-blue)

---

## What it does

CyberSentinel takes a raw security alert — a log line, a WAF event, an EDR detection — and runs it through a three-agent pipeline that produces:

- **Severity verdict** (Critical / High / Medium / Low) with a step-by-step reasoning chain
- **Structured triage JSON** — affected systems, exploitability, business impact, ATT&CK techniques, CVE references
- **Full IR playbook** in Markdown — executive summary, attack chain, containment, eradication, recovery, lessons learned
- **Threat intelligence context** — top-5 relevant CVEs and ATT&CK techniques retrieved from a local ChromaDB vector store

Everything runs on your machine. No API keys. No cloud.

---

## Architecture

```
Raw Alert
    │
    ▼
┌─────────────────┐   RAG (top-5)   ┌──────────────────────────┐
│  Researcher     │◄────────────────►│  ChromaDB Vector Store   │
│  Agent          │                  │  NVD CVEs + MITRE ATT&CK │
└────────┬────────┘                  └──────────────────────────┘
         │ ResearchResult (Pydantic)
         ▼
┌─────────────────┐
│  Triage         │  5-step chain-of-thought → TriageResult JSON
│  Agent          │  severity · exploitability · business impact
└────────┬────────┘
         │ TriageResult (Pydantic)
         ▼
┌─────────────────┐
│  Playbook       │  IR playbook → Playbook JSON + Markdown
│  Writer Agent   │
└────────┬────────┘
         │ PipelineOutput (Pydantic)
         ▼
  FastAPI /alert  ◄──►  Streamlit Dashboard
```

**Orchestration:** LangGraph `StateGraph` — `researcher → triage → playbook_writer → END`  
**LLM:** Ollama (local) — llama3, mistral, phi3, gemma2, or any model you have pulled  
**Vector store:** ChromaDB (persistent, local)  
**All inter-agent data is Pydantic-validated** — no raw string passing between agents

---

## Project structure

```
cybersentinel/
├── agents/
│   ├── researcher.py       # RAG agent — CVE/ATT&CK lookup with citations
│   ├── triage.py           # Chain-of-thought severity reasoning → JSON
│   ├── playbook_writer.py  # IR playbook generation → JSON + Markdown
│   └── utils.py            # JSON extraction, retry logic, truncation repair
├── pipeline/
│   └── graph.py            # LangGraph StateGraph wiring all 3 agents
├── rag/
│   ├── ingest.py           # NVD CVE + MITRE ATT&CK ingestion → ChromaDB
│   └── retriever.py        # Top-5 chunk retrieval with source citations
├── api/
│   └── main.py             # FastAPI: POST /alert, GET /health, GET /alerts/samples
├── dashboard/
│   └── app.py              # Streamlit dashboard (3-panel + session metrics)
├── eval/
│   ├── test_cases.json     # 12 ground-truth alert → expected triage pairs
│   └── harness.py          # Scoring: triage accuracy, faithfulness, completeness
├── models/
│   └── schemas.py          # Pydantic models: Alert, TriageResult, Playbook, etc.
├── tests/
│   └── test_pipeline.py    # 31 pytest cases (all mocked — no Ollama needed)
├── config.py               # OLLAMA_BASE_URL, OLLAMA_MODEL, ChromaDB path
├── run.sh                  # One-command local launcher
├── requirements.txt
├── Dockerfile
└── docker-compose.yml      # ollama + api + dashboard services
```

---

## Quickstart

### Option A — one command (recommended)

```bash
# 1. Install Ollama  →  https://ollama.com
# 2. Pull a model
ollama pull llama3

# 3. Clone and run
git clone https://github.com/YOUR_USERNAME/cybersentinel.git
cd cybersentinel
bash run.sh
```

`run.sh` handles everything: checks Ollama, pulls the model if missing, installs Python deps, ingests threat intel, and starts both the API and dashboard.

| Service   | URL                          |
|-----------|------------------------------|
| Dashboard | http://localhost:8501        |
| API docs  | http://localhost:8000/docs   |

Press `Ctrl+C` to stop everything cleanly.

---

### Option B — Docker

```bash
git clone https://github.com/YOUR_USERNAME/cybersentinel.git
cd cybersentinel
docker-compose up --build
```

To use a different model:

```bash
OLLAMA_MODEL=mistral docker-compose up --build
```

---

### Option C — manual

```bash
pip install -r requirements.txt

# Ingest threat intel into ChromaDB (one-time, ~30s)
python3 -m rag.ingest

# Terminal 1 — API
uvicorn api.main:app --port 8000

# Terminal 2 — Dashboard
streamlit run dashboard/app.py --server.port 8501
```

---

## Choosing a model

| Model        | Pull command            | RAM   | Notes                        |
|--------------|-------------------------|-------|------------------------------|
| Llama 3 8B   | `ollama pull llama3`    | ~5 GB | Default, good balance        |
| Mistral 7B   | `ollama pull mistral`   | ~4 GB | Fast, reliable JSON output   |
| Phi-3 Mini   | `ollama pull phi3`      | ~2 GB | Lightweight, low-spec machines |
| Gemma 2 9B   | `ollama pull gemma2`    | ~6 GB | Strong reasoning             |

Switch at any time — no code changes needed:

```bash
OLLAMA_MODEL=mistral bash run.sh
```

---

## API usage

```bash
# Submit an alert
curl -X POST http://localhost:8000/alert \
  -H "Content-Type: application/json" \
  -d '{"raw_text": "WAF detected SQL injection on /login — UNION SELECT payloads from 192.168.1.45", "source": "WAF"}'

# Health check
curl http://localhost:8000/health

# Load sample alerts
curl http://localhost:8000/alerts/samples
```

---

## Sample input / output

**Input:**
```
EDR detected cmd.exe spawning powershell.exe with base64 encoded payload,
followed by rapid file encryption (.locked extension) and DNS queries to
randomized subdomains every 30 seconds.
```

**Triage output:**
```json
{
  "alert_id": "ALERT-A1B2C3D4",
  "severity": "Critical",
  "affected_systems": ["endpoint", "network", "DNS"],
  "exploitability": "High — active ransomware execution in progress",
  "business_impact": "Full data encryption and operational shutdown",
  "attack_techniques": ["T1071.004", "T1486"],
  "cve_references": ["CVE-2024-5678"],
  "reasoning_chain": [
    {"step": "Step 1: Identify threat type", "reasoning": "Base64 PowerShell + file encryption = ransomware"},
    {"step": "Step 2: Assess exploitability", "reasoning": "Already executing on endpoint"},
    {"step": "Step 3: Determine affected systems", "reasoning": "Endpoint and DNS infrastructure"},
    {"step": "Step 4: Evaluate business impact", "reasoning": "Data loss and operational disruption"},
    {"step": "Step 5: Assign severity", "reasoning": "Critical — active in-progress attack"}
  ],
  "confidence": 0.94,
  "recommendation": "Immediately isolate affected endpoint from network"
}
```

**Playbook excerpt:**
```markdown
# Incident Response Playbook
## IR Playbook: Ransomware with C2 Communication

**Severity:** Critical

## Executive Summary
A ransomware attack is actively encrypting files while maintaining C2
communication via DNS tunneling. Immediate isolation is required.

## Containment Steps
1. Isolate affected endpoint from network (pull cable / disable NIC)
2. Block all DNS queries to external resolvers at perimeter firewall
3. Snapshot affected system for forensic analysis
```

---

## Running tests

```bash
# Unit tests — no Ollama needed, all LLM calls are mocked
pytest tests/ -v
```

```
31 passed in 0.94s
```

---

## Eval harness

Runs the full pipeline against 12 ground-truth test cases and scores three metrics:

```bash
python3 eval/harness.py --max 5 --output eval_results.json
```

| Metric                      | Description                                              |
|-----------------------------|----------------------------------------------------------|
| Triage accuracy %           | Exact match = 1.0, adjacent severity = 0.5, far = 0.0   |
| Avg reasoning faithfulness  | Reasoning chain completeness + substance score (0–1)     |
| Avg playbook completeness   | All 6 sections present and non-empty (0–1)               |

Typical results with Llama 3 / Mistral:

| Metric                    | Score  |
|---------------------------|--------|
| Triage accuracy           | ~85%   |
| Reasoning faithfulness    | ~0.88  |
| Playbook completeness     | ~0.95  |
| Avg analysis time         | ~15–25s |

---

## Tech stack

| Layer          | Technology                        |
|----------------|-----------------------------------|
| LLM            | Ollama (local) — any GGUF model   |
| Orchestration  | LangGraph StateGraph              |
| RAG            | ChromaDB + sentence-transformers  |
| API            | FastAPI + Pydantic                |
| Dashboard      | Streamlit                         |
| Data sources   | NVD CVE API 2.0, MITRE ATT&CK STIX |
| Tests          | pytest (31 cases, all mocked)     |
| Deploy         | Docker + docker-compose           |

---

## Key design decisions

- **Pydantic everywhere** — every agent boundary is schema-validated; no raw strings passed between agents
- **JSON mode** — Ollama's `response_format: json_object` prevents truncated/malformed output from local models
- **Retry + repair** — `call_with_retry` retries with exponential backoff; `extract_json` handles fenced, embedded, and truncated JSON
- **Citation discipline** — RAG retriever returns `citation_id` per chunk; the LLM prompt explicitly forbids referencing IDs not in context
- **Offline-first** — synthetic fallback data for NVD and MITRE if feeds are unreachable at startup

---

## Contributing

1. Fork the repo
2. Create a feature branch: `git checkout -b feature/my-thing`
3. Make your changes and run `pytest tests/ -v`
4. Open a pull request

---

## License

MIT — see [LICENSE](LICENSE) for details.
