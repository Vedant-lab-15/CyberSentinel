"""FastAPI app: POST /alert → PipelineOutput, GET /health"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import uuid

from models.schemas import Alert, PipelineOutput
from pipeline.graph import run_pipeline
from rag.ingest import run_ingestion


@asynccontextmanager
async def lifespan(app: FastAPI):
    run_ingestion()
    yield


app = FastAPI(title="CyberSentinel API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class AlertRequest(BaseModel):
    raw_text: str
    source: Optional[str] = "manual"
    alert_id: Optional[str] = None


@app.get("/health")
def health():
    return {"status": "ok", "service": "CyberSentinel"}


@app.post("/alert", response_model=PipelineOutput)
def process_alert(req: AlertRequest):
    alert_id = req.alert_id or f"ALERT-{uuid.uuid4().hex[:8].upper()}"
    alert = Alert(
        alert_id=alert_id,
        raw_text=req.raw_text,
        source=req.source,
    )
    try:
        output = run_pipeline(alert)
        return output
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/alerts/samples")
def get_sample_alerts():
    """Returns the 5 synthetic sample alerts for demo purposes."""
    return SAMPLE_ALERTS


SAMPLE_ALERTS = [
    {"id": "ALERT-SQL001", "text": "Web application firewall detected 500+ SQL injection attempts against /login endpoint from IP 192.168.1.45. Payloads include UNION SELECT and DROP TABLE statements. Database error messages visible in responses.", "source": "WAF"},
    {"id": "ALERT-RANSOM001", "text": "EDR detected suspicious process tree: cmd.exe spawning powershell.exe with base64 encoded payload, followed by rapid file encryption (.locked extension) and DNS queries to randomized subdomains every 30 seconds.", "source": "EDR"},
    {"id": "ALERT-PRIV001", "text": "SIEM alert: user 'jsmith' executed 'sudo su -' successfully at 02:34 AM from workstation WS-042. This user has no prior sudo history. Followed by /etc/passwd modification and new user 'svc_backup' creation.", "source": "SIEM"},
    {"id": "ALERT-PHISH001", "text": "Email security gateway flagged: 47 employees received email from spoofed CEO address with subject 'Urgent: Wire Transfer Required'. Email contains link to credential harvesting page mimicking corporate SSO portal.", "source": "Email Gateway"},
    {"id": "ALERT-LATERAL001", "text": "Network IDS detected pass-the-hash attack: workstation WS-101 authenticating to 12 different servers using NTLM hashes within 3 minutes. Source account is domain admin. Unusual for this time of day (3 AM).", "source": "IDS"},
]
