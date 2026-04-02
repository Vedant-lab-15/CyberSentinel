"""
Ingests NVD CVE feed and MITRE ATT&CK STIX data into ChromaDB.
Run once on startup or manually: python -m rag.ingest
"""
import json
import requests
import chromadb
from chromadb.utils import embedding_functions
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from config import CHROMA_PATH, COLLECTION_NAME, NVD_FEED_URL, MITRE_ATTACK_URL


def get_chroma_collection():
    client = chromadb.PersistentClient(path=CHROMA_PATH)
    ef = embedding_functions.DefaultEmbeddingFunction()
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        embedding_function=ef,
        metadata={"hnsw:space": "cosine"},
    )
    return collection


def ingest_nvd(collection, max_cves: int = 200):
    """Fetch recent CVEs from NVD API 2.0 and embed them."""
    print(f"[ingest] Fetching NVD CVEs...")
    try:
        resp = requests.get(NVD_FEED_URL, timeout=30)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        print(f"[ingest] NVD fetch failed: {e}. Using synthetic fallback.")
        data = {"vulnerabilities": _synthetic_cves()}

    vulnerabilities = data.get("vulnerabilities", [])[:max_cves]
    docs, ids, metas = [], [], []

    for item in vulnerabilities:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")
        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description")
        metrics = cve.get("metrics", {})
        cvss_score = None
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics and metrics[key]:
                cvss_score = metrics[key][0].get("cvssData", {}).get("baseScore")
                break

        text = f"CVE ID: {cve_id}\nDescription: {desc}\nCVSS Score: {cvss_score}"
        docs.append(text)
        ids.append(cve_id)
        metas.append({"source": "NVD", "cve_id": cve_id, "cvss_score": str(cvss_score or "N/A")})

    if docs:
        # Upsert in batches of 50
        for i in range(0, len(docs), 50):
            collection.upsert(documents=docs[i:i+50], ids=ids[i:i+50], metadatas=metas[i:i+50])
        print(f"[ingest] Embedded {len(docs)} CVEs into ChromaDB.")


def ingest_mitre(collection, max_techniques: int = 150):
    """Fetch MITRE ATT&CK STIX and embed techniques."""
    print(f"[ingest] Fetching MITRE ATT&CK...")
    try:
        resp = requests.get(MITRE_ATTACK_URL, timeout=60)
        resp.raise_for_status()
        stix = resp.json()
    except Exception as e:
        print(f"[ingest] MITRE fetch failed: {e}. Using synthetic fallback.")
        stix = {"objects": _synthetic_techniques()}

    techniques = [
        o for o in stix.get("objects", [])
        if o.get("type") == "attack-pattern" and not o.get("revoked", False)
    ][:max_techniques]

    docs, ids, metas = [], [], []
    for t in techniques:
        ext_refs = t.get("external_references", [])
        technique_id = next(
            (r["external_id"] for r in ext_refs if r.get("source_name") == "mitre-attack"), t["id"]
        )
        name = t.get("name", "Unknown")
        desc = t.get("description", "")[:500]
        text = f"ATT&CK Technique: {technique_id} - {name}\nDescription: {desc}"
        uid = f"attack-{technique_id}"
        docs.append(text)
        ids.append(uid)
        metas.append({"source": "MITRE ATT&CK", "technique_id": technique_id, "name": name})

    if docs:
        for i in range(0, len(docs), 50):
            collection.upsert(documents=docs[i:i+50], ids=ids[i:i+50], metadatas=metas[i:i+50])
        print(f"[ingest] Embedded {len(docs)} ATT&CK techniques into ChromaDB.")


def _synthetic_cves():
    """Fallback synthetic CVE data if NVD is unreachable."""
    return [
        {"cve": {"id": "CVE-2024-1234", "descriptions": [{"lang": "en", "value": "SQL injection vulnerability in web application login form allowing unauthenticated remote code execution."}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}},
        {"cve": {"id": "CVE-2024-5678", "descriptions": [{"lang": "en", "value": "Ransomware C2 communication via encrypted DNS tunneling, enabling data exfiltration and remote command execution."}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.5}}]}}},
        {"cve": {"id": "CVE-2024-9012", "descriptions": [{"lang": "en", "value": "Privilege escalation via misconfigured sudo rules allowing local user to gain root access."}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.8}}]}}},
        {"cve": {"id": "CVE-2024-3456", "descriptions": [{"lang": "en", "value": "Phishing campaign exploiting OAuth token theft via malicious redirect URIs in third-party applications."}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 6.5}}]}}},
        {"cve": {"id": "CVE-2024-7890", "descriptions": [{"lang": "en", "value": "Lateral movement via pass-the-hash attack using stolen NTLM credentials across Windows domain."}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]}}},
    ]


def _synthetic_techniques():
    """Fallback synthetic ATT&CK techniques."""
    return [
        {"type": "attack-pattern", "id": "attack-pattern--1", "name": "SQL Injection", "description": "Adversaries may use SQL injection to manipulate backend databases.", "external_references": [{"source_name": "mitre-attack", "external_id": "T1190"}]},
        {"type": "attack-pattern", "id": "attack-pattern--2", "name": "Command and Control via DNS", "description": "Adversaries use DNS tunneling for C2 communication.", "external_references": [{"source_name": "mitre-attack", "external_id": "T1071.004"}]},
        {"type": "attack-pattern", "id": "attack-pattern--3", "name": "Privilege Escalation via Sudo", "description": "Exploiting sudo misconfigurations to escalate privileges.", "external_references": [{"source_name": "mitre-attack", "external_id": "T1548.003"}]},
        {"type": "attack-pattern", "id": "attack-pattern--4", "name": "Spearphishing Link", "description": "Phishing emails with malicious links to steal credentials.", "external_references": [{"source_name": "mitre-attack", "external_id": "T1566.002"}]},
        {"type": "attack-pattern", "id": "attack-pattern--5", "name": "Pass the Hash", "description": "Using stolen password hashes for lateral movement.", "external_references": [{"source_name": "mitre-attack", "external_id": "T1550.002"}]},
    ]


def run_ingestion():
    collection = get_chroma_collection()
    count = collection.count()
    if count > 10:
        print(f"[ingest] ChromaDB already has {count} documents. Skipping re-ingestion.")
        return collection
    ingest_nvd(collection)
    ingest_mitre(collection)
    print(f"[ingest] Total documents in ChromaDB: {collection.count()}")
    return collection


if __name__ == "__main__":
    run_ingestion()
