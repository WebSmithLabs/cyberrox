# CyberTriage Lite v1.0 (`cyberox`)

A rapid-deployment **Cyber Triage Tool for Digital Forensic Investigation** built for **IT HAPPENS @ RAALE #16**.

## Features & Forensic Guarantees
- **Read-Only Quarantine Preservation:** Uploaded evidence is stored under `quarantine/` with `chmod 0444`, SHA-256 hashed on ingestion, and re-verified post-scan. Source files are never altered.
- **Strict Input Validation & Inert Static Parsing:** Sanitizes filenames (`os.path.basename` + regex whitelist), rejects unsupported extensions, empty/corrupt files, and files >25 MB with HTTP 400. Never executes uploaded files.
- **Supported Formats:**
  - System / Auth logs (`.log`, `.txt`)
  - Network / Connection & Registry telemetry (`.csv`, `.json`)
  - RAW / Binary disk image metadata & streaming SHA-256 verification (`.raw`, `.dd`, `.img`)
- **Explainable Deterministic Scoring (0–100):**
  - Known IOC Match (`+40`)
  - Persistence-Related Artifact (`+20`)
  - Unusual Event Frequency (`+15`)
  - Rare or Unexpected Location (`+10`)
  - Corroborating Evidence (`+15`)
- **Chain-of-Custody Audit Trail:** Records `CASE_CREATED`, `EVIDENCE_IMPORTED`, `HASH_VERIFIED`, `SCAN_EXECUTED`, `FINDING_REVIEWED`, and `REPORT_EXPORTED` with UTC & IST timestamps.
- **Reporting (PDF, JSON, CSV):** Distinguishes Observed Raw Facts from Advisory Heuristic Alerts and includes the mandatory Limitations & Hash Integrity Note.

## Quick Start

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn main:app --reload
```

Open `http://127.0.0.1:8000` and click **Load Demo Incident & Run Triage**.

## Running Acceptance Tests (T1–T12)

```bash
.venv/bin/pytest -v test_triage.py
```
