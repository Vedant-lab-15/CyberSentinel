import os
from pathlib import Path

# LLM — Ollama (local, no API key required)
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
# Change to any model you have pulled: llama3, mistral, phi3, gemma2, etc.
MODEL_NAME = os.getenv("OLLAMA_MODEL", "llama3")

# ChromaDB
CHROMA_PATH = os.getenv("CHROMA_PATH", "./chroma_db")
COLLECTION_NAME = "cybersentinel_cve"

# NVD feed (recent CVEs)
NVD_FEED_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=100&startIndex=0"

# MITRE ATT&CK STIX
MITRE_ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

# API
API_HOST = os.getenv("API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("API_PORT", "8000"))

# Paths
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
