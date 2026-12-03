"""Automated acceptance test suite (T1 - T12) for CyberTriage Lite v1.0."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import stat
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide an isolated TestClient with its own SQLite DB and quarantine dir."""
    db_file = tmp_path / "test_cybertriage.db"
    q_dir = tmp_path / "quarantine"
    monkeypatch.setenv("CYBERTRIAGE_DB_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("CYBERTRIAGE_QUARANTINE_DIR", str(q_dir))

    import importlib
    import main as app_module

    importlib.reload(app_module)
    app_module.init_db()
    with TestClient(app_module.app) as tc:
        yield tc, app_module


def _create_case(tc: TestClient, title: str = "Test Incident", examiner: str = "Alice DFIR") -> str:
    resp = tc.post("/api/cases", json={"title": title, "examiner": examiner, "notes": "Automated test"})
    assert resp.status_code == 201
    return resp.json()["case_id"]


def test_t1_supported_evidence_ingestion(client):
    """T1: Ingest .log, .csv, .json, and .raw/.dd files and extract typed artifacts."""
    tc, main_mod = client
    case_id = _create_case(tc)

    # 1. .log file
    auth_bytes = (main_mod.SAMPLE_EVIDENCE_DIR / "auth_incident.log").read_bytes()
    r1 = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth_incident.log", auth_bytes, "text/plain")},
        data={"source": "/var/log/auth.log", "examiner": "Alice"},
    )
    assert r1.status_code == 201
    assert r1.json()["artifacts_extracted"] == 10

    # 2. .csv file
    csv_bytes = (main_mod.SAMPLE_EVIDENCE_DIR / "network_connections.csv").read_bytes()
    r2 = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("network_connections.csv", csv_bytes, "text/csv")},
        data={"source": "EDR CSV", "examiner": "Alice"},
    )
    assert r2.status_code == 201
    assert r2.json()["artifacts_extracted"] == 8

    # 3. .json file
    json_payload = json.dumps(
        [
            {
                "timestamp": "2026-12-03T02:15:00Z",
                "src_ip": "10.10.20.45",
                "dst_ip": "198.51.100.77",
                "dst_port": "8443",
                "process": "svchost_upd.exe",
                "action": "outbound_connect",
            }
        ]
    ).encode("utf-8")
    r3 = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("telemetry.json", json_payload, "application/json")},
        data={"source": "JSON Export", "examiner": "Alice"},
    )
    assert r3.status_code == 201
    assert r3.json()["artifacts_extracted"] == 1

    # 4. .raw binary disk image metadata handler (MBR 0x55AA signature, never executed)
    raw_img = bytearray(1024)
    raw_img[510:512] = b"\x55\xaa"
    r4 = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("disk_mbr.raw", bytes(raw_img), "application/octet-stream")},
        data={"source": "/dev/sda", "examiner": "Alice"},
    )
    assert r4.status_code == 201
    assert r4.json()["artifacts_extracted"] == 1

    artifacts = tc.get(f"/api/cases/{case_id}/artifacts").json()
    types = {a["artifact_type"] for a in artifacts}
    assert {"system_log", "network", "registry", "file_meta"}.issubset(types)


def test_t2_hash_integrity_verification(client):
    """T2: SHA-256 computed on ingestion matches post-scan SHA-256 and source bytes."""
    tc, main_mod = client
    case_id = _create_case(tc)
    raw = (main_mod.SAMPLE_EVIDENCE_DIR / "auth_incident.log").read_bytes()
    expected_sha = hashlib.sha256(raw).hexdigest()

    resp = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth_incident.log", raw, "text/plain")},
        data={"source": "Host auth.log", "examiner": "Alice"},
    )
    assert resp.status_code == 201
    ev = resp.json()["evidence"]
    assert ev["sha256_initial"] == expected_sha
    assert ev["sha256_post_scan"] == expected_sha
    assert ev["integrity_status"] == "Verified"


def test_t3_unsupported_empty_oversized_and_traversal_rejected(client):
    """T3: Unsupported extensions, path traversal, empty, and >25MB files return HTTP 400."""
    tc, _ = client
    case_id = _create_case(tc)

    # Unsupported extension (.exe)
    r_exe = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("payload.exe", b"MZdummy", "application/octet-stream")},
        data={"source": "USB", "examiner": "Alice"},
    )
    assert r_exe.status_code == 400
    assert "Unsupported file extension" in r_exe.json()["detail"]

    # Path traversal with no supported extension
    r_trav = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("../../etc/passwd", b"root:x:0:0:", "text/plain")},
        data={"source": "Traversal", "examiner": "Alice"},
    )
    assert r_trav.status_code == 400

    # Empty file (0 bytes)
    r_empty = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("empty.log", b"", "text/plain")},
        data={"source": "Empty", "examiner": "Alice"},
    )
    assert r_empty.status_code == 400
    assert "Empty file" in r_empty.json()["detail"]

    # Oversized file (>25 MB)
    oversized = b"A" * (25 * 1024 * 1024 + 10)
    r_big = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("huge.log", oversized, "text/plain")},
        data={"source": "Big", "examiner": "Alice"},
    )
    assert r_big.status_code == 400
    assert "25 MB" in r_big.json()["detail"]

    # Path traversal with valid .log extension is sanitized inside quarantine
    r_safe = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("../../nested/dir/safe_check.log", b"2026-12-03T01:00:00Z systemd[1]: OK\n", "text/plain")},
        data={"source": "Nested", "examiner": "Alice"},
    )
    assert r_safe.status_code == 201
    assert r_safe.json()["evidence"]["name"] == "safe_check.log"


def test_t4_corrupt_input_rejected_cleanly(client):
    """T4: Corrupt JSON/CSV/binary-in-log returns HTTP 400 without partial DB records."""
    tc, main_mod = client
    case_id = _create_case(tc)

    corrupt_json = (main_mod.SAMPLE_EVIDENCE_DIR / "corrupt_sample.json").read_bytes()
    r1 = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("corrupt_sample.json", corrupt_json, "application/json")},
        data={"source": "Corrupt JSON", "examiner": "Alice"},
    )
    assert r1.status_code == 400
    assert "Corrupt JSON" in r1.json()["detail"]

    # Header-only CSV (no rows)
    r2 = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("empty_rows.csv", b"timestamp,src_ip,dst_ip\n", "text/csv")},
        data={"source": "Empty CSV", "examiner": "Alice"},
    )
    assert r2.status_code == 400

    # Binary NUL bytes in .log
    r3 = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("bad.log", b"2026-12-03T01:00:00Z\x00\xff\xfe", "text/plain")},
        data={"source": "Bad log", "examiner": "Alice"},
    )
    assert r3.status_code == 400

    # Ensure zero corrupt evidence entries were saved
    ev_list = tc.get(f"/api/cases/{case_id}/evidence").json()
    assert len(ev_list) == 0


def test_t5_ioc_match_triggers_40_points(client):
    """T5: Exact match against synthetic [DEMO TEST IOC] list adds +40 Known IOC Match."""
    tc, main_mod = client
    case_id = _create_case(tc)
    raw = (main_mod.SAMPLE_EVIDENCE_DIR / "auth_incident.log").read_bytes()

    tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth_incident.log", raw, "text/plain")},
        data={"source": "/var/log/auth.log", "examiner": "Alice"},
    )
    findings = tc.get(f"/api/cases/{case_id}/findings").json()
    assert len(findings) > 0
    ioc_findings = [
        f for f in findings if any(b["factor"] == "Known IOC Match" and b["points"] == 40 for b in f["score_breakdown"])
    ]
    assert len(ioc_findings) >= 1


def test_t6_benign_sample_zero_high_medium_alerts(client):
    """T6: Benign activity sample produces zero High/Medium alerts while recording observed facts."""
    tc, main_mod = client
    case_id = _create_case(tc)
    raw = (main_mod.SAMPLE_EVIDENCE_DIR / "benign_activity.log").read_bytes()

    resp = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("benign_activity.log", raw, "text/plain")},
        data={"source": "/var/log/syslog", "examiner": "Alice"},
    )
    assert resp.status_code == 201
    assert resp.json()["artifacts_extracted"] == 5

    findings = tc.get(f"/api/cases/{case_id}/findings").json()
    high_med = [f for f in findings if f["severity"] in {"High", "Medium"}]
    assert len(high_med) == 0
    assert len(findings) == 0


def test_t7_explainable_scoring_and_bands(client):
    """T7: Deterministic scoring capped at 100, exact bands, and itemized breakdown."""
    tc, _ = client
    seed_res = tc.post("/api/demo/seed").json()
    case_id = seed_res["case_id"]

    findings = tc.get(f"/api/cases/{case_id}/findings").json()
    severities = {f["severity"] for f in findings}
    assert {"High", "Medium", "Low"}.issubset(severities)

    for f in findings:
        assert 0 <= f["score"] <= 100
        if f["score"] >= 70:
            assert f["severity"] == "High"
        elif f["score"] >= 40:
            assert f["severity"] == "Medium"
        else:
            assert f["severity"] == "Low"

        breakdown_sum = sum(item["points"] for item in f["score_breakdown"])
        assert f["score"] == min(100, breakdown_sum)
        for item in f["score_breakdown"]:
            assert {"factor", "points", "reason"}.issubset(item.keys())


def test_t8_chronological_timeline_ordering(client):
    """T8: Timeline returns all events sorted ascending by event_time and supports filters."""
    tc, _ = client
    case_id = tc.post("/api/demo/seed").json()["case_id"]

    tl = tc.get(f"/api/cases/{case_id}/timeline").json()
    assert len(tl) == 23  # 10 auth_incident + 8 network_connections + 5 benign_activity
    timestamps = [item["event_time"] for item in tl]
    assert timestamps == sorted(timestamps)

    high_only = tc.get(f"/api/cases/{case_id}/timeline", params={"severity": "High"}).json()
    assert len(high_only) > 0
    assert all(item["severity"] == "High" for item in high_only)


def test_t9_pdf_export_valid_and_complete(client):
    """T9: PDF export returns valid PDF containing tool version, hashes, and integrity note."""
    tc, _ = client
    case_id = tc.post("/api/demo/seed").json()["case_id"]

    resp = tc.get(f"/api/cases/{case_id}/export/pdf")
    assert resp.status_code == 200
    assert "application/pdf" in resp.headers["content-type"]
    pdf_bytes = resp.content
    assert pdf_bytes.startswith(b"%PDF-")
    assert b"%%EOF" in pdf_bytes[-128:]

    import base64

    # Extract uncompressed PDF data and ReportLab ASCII85+FlateDecode page streams
    extracted_chunks = [pdf_bytes.decode("latin-1", errors="ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", pdf_bytes, re.DOTALL):
        raw_stream = match.group(1).strip()
        try:
            decoded_a85 = base64.a85decode(raw_stream, adobe=raw_stream.endswith(b"~>"))
            extracted_chunks.append(zlib.decompress(decoded_a85).decode("latin-1", errors="ignore"))
        except Exception:
            try:
                extracted_chunks.append(zlib.decompress(raw_stream).decode("latin-1", errors="ignore"))
            except zlib.error:
                pass
    joined = "\n".join(extracted_chunks)
    assert "CyberTriage Lite v1.0" in joined
    assert "SHA-256 hash proves byte-level identity" in joined
    assert case_id in joined


def test_t10_json_and_csv_exports(client):
    """T10: JSON and CSV exports distinguish observed facts vs alerts and include hashes & disclaimer."""
    tc, _ = client
    case_id = tc.post("/api/demo/seed").json()["case_id"]

    # JSON export
    rj = tc.get(f"/api/cases/{case_id}/export/json")
    assert rj.status_code == 200
    jdata = rj.json()
    assert jdata["tool"] == "CyberTriage Lite v1.0"
    assert jdata["case"]["case_id"] == case_id
    assert "A SHA-256 hash proves byte-level identity" in jdata["limitations_and_hash_integrity_note"]
    assert len(jdata["evidence"]) == 3
    assert all(ev["sha256_initial"] == ev["sha256_post_scan"] for ev in jdata["evidence"])
    assert len(jdata["observed_raw_facts"]) == 23
    assert len(jdata["heuristic_triage_alerts"]) > 0

    # CSV export
    rc = tc.get(f"/api/cases/{case_id}/export/csv")
    assert rc.status_code == 200
    csv_text = rc.text
    assert "CyberTriage Lite v1.0" in csv_text
    assert "A SHA-256 hash proves byte-level identity" in csv_text
    assert "HEURISTIC_TRIAGE_ALERT" in csv_text
    assert "OBSERVED_RAW_FACT" in csv_text

    rows = list(csv.reader(io.StringIO(csv_text)))
    assert any(r and r[0] == "HEURISTIC_TRIAGE_ALERT" for r in rows)
    assert any(r and r[0] == "OBSERVED_RAW_FACT" for r in rows)


def test_t11_audit_trail_logs_all_custody_actions(client):
    """T11: Chain-of-custody audit log records every lifecycle action."""
    tc, main_mod = client
    case_id = _create_case(tc, examiner="Inspector Raj")
    raw = (main_mod.SAMPLE_EVIDENCE_DIR / "auth_incident.log").read_bytes()

    tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth_incident.log", raw, "text/plain")},
        data={"source": "Host auth.log", "examiner": "Inspector Raj"},
    )
    findings = tc.get(f"/api/cases/{case_id}/findings").json()
    fid = findings[0]["finding_id"]

    r_rev = tc.patch(
        f"/api/findings/{fid}",
        json={"review_status": "Confirmed", "examiner_notes": "Confirmed brute force.", "examiner": "Inspector Raj"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["review_status"] == "Confirmed"

    tc.get(f"/api/cases/{case_id}/export/json", params={"examiner": "Inspector Raj"})

    audit = tc.get(f"/api/cases/{case_id}/audit").json()
    actions = [e["action"] for e in audit]
    for required in (
        "CASE_CREATED",
        "EVIDENCE_IMPORTED",
        "HASH_VERIFIED",
        "SCAN_EXECUTED",
        "FINDING_REVIEWED",
        "REPORT_EXPORTED",
    ):
        assert required in actions


def test_t12_read_only_source_preservation(client):
    """T12: Quarantined evidence is chmod 0444 read-only and original sample file is untouched."""
    tc, main_mod = client
    sample_file = main_mod.SAMPLE_EVIDENCE_DIR / "auth_incident.log"
    before_bytes = sample_file.read_bytes()
    before_sha = hashlib.sha256(before_bytes).hexdigest()

    case_id = _create_case(tc)
    resp = tc.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth_incident.log", before_bytes, "text/plain")},
        data={"source": "Host auth.log", "examiner": "Alice"},
    )
    assert resp.status_code == 201
    q_path = Path(resp.json()["evidence"]["quarantine_path"])
    assert q_path.exists()

    # Check chmod 0444 (read-only, zero write/exec permission bits)
    mode = stat.S_IMODE(os.stat(q_path).st_mode)
    assert mode == 0o444

    # Original sample file unchanged
    after_sha = hashlib.sha256(sample_file.read_bytes()).hexdigest()
    assert before_sha == after_sha


def test_ui_and_health_endpoints(client):
    """Verify FastAPI serves the single-page UI and offline health status."""
    tc, _ = client
    r_health = tc.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["external_network_calls"] is False

    r_ui = tc.get("/")
    assert r_ui.status_code == 200
    assert "CyberTriage Lite" in r_ui.text
