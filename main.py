"""CyberTriage Lite v1.0 - Digital Forensic Triage Tool Backend.

Provides read-only quarantine ingestion, SHA-256 integrity verification,
safe static parsers (.log, .txt, .csv, .json, .raw, .dd, .img),
explainable deterministic scoring, chain-of-custody audit logging,
and PDF/JSON/CSV report generation.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import Column, ForeignKey, Integer, String, Text, create_engine
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker

# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------

TOOL_NAME = "CyberTriage Lite"
TOOL_VERSION = "v1.0"
TOOL_FULL_NAME = f"{TOOL_NAME} {TOOL_VERSION}"

ADVISORY_DISCLAIMER = (
    "Advisory Triage Alert: Findings are heuristic indicators generated from "
    "static artifact inspection and local watchlist matching. They require "
    "human investigator verification and do not constitute autonomous proof "
    "of maliciousness."
)

HASH_INTEGRITY_NOTE = (
    "A SHA-256 hash proves byte-level identity at the time measured; it does "
    "not prove evidence authenticity or that a flagged artifact is malicious. "
    "All findings are advisory and require human verification."
)

MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB
ALLOWED_EXTENSIONS = {".log", ".txt", ".csv", ".json", ".raw", ".dd", ".img"}
VALID_CASE_STATUSES = {"Open", "In Review", "Closed"}
VALID_REVIEW_STATUSES = {"Needs Review", "Confirmed", "Dismissed", "False Positive"}
VALID_IOC_TYPES = {"hash", "ip", "domain", "url", "path", "process"}

IST_OFFSET = timezone(timedelta(hours=5, minutes=30))

BASE_DIR = Path(__file__).resolve().parent
DATABASE_URL = os.getenv("CYBERTRIAGE_DB_URL", f"sqlite:///{BASE_DIR / 'cybertriage.db'}")
QUARANTINE_DIR = Path(os.getenv("CYBERTRIAGE_QUARANTINE_DIR", str(BASE_DIR / "quarantine")))
SAMPLE_EVIDENCE_DIR = BASE_DIR / "sample_evidence"
STATIC_DIR = BASE_DIR / "static"

# ---------------------------------------------------------------------------
# Database Setup (SQLAlchemy / SQLite)
# ---------------------------------------------------------------------------

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Case(Base):
    __tablename__ = "cases"

    case_id = Column(String(64), primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    examiner = Column(String(128), nullable=False)
    created_at = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, default="Open")
    notes = Column(Text, nullable=False, default="")

    evidence_items = relationship("Evidence", back_populates="case", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="case", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"

    evidence_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    file_type = Column(String(32), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    source = Column(String(255), nullable=False)
    sha256_initial = Column(String(64), nullable=False)
    sha256_post_scan = Column(String(64), nullable=False)
    imported_at = Column(String(64), nullable=False)
    integrity_status = Column(String(32), nullable=False, default="Verified")
    quarantine_path = Column(String(512), nullable=False)

    case = relationship("Case", back_populates="evidence_items")
    artifacts = relationship("Artifact", back_populates="evidence", cascade="all, delete-orphan")


class Artifact(Base):
    __tablename__ = "artifacts"

    artifact_id = Column(String(64), primary_key=True, index=True)
    evidence_id = Column(String(64), ForeignKey("evidence.evidence_id"), nullable=False, index=True)
    artifact_type = Column(String(32), nullable=False)  # file_meta / system_log / registry / network
    value = Column(String(512), nullable=False)
    source_path = Column(String(512), nullable=False)
    record_offset = Column(Integer, nullable=False, default=0)
    event_time = Column(String(64), nullable=False)
    raw_snippet = Column(Text, nullable=False)
    metadata_json = Column(Text, nullable=False, default="{}")

    evidence = relationship("Evidence", back_populates="artifacts")
    findings = relationship("Finding", back_populates="artifact", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    finding_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    artifact_id = Column(String(64), ForeignKey("artifacts.artifact_id"), nullable=False, index=True)
    rule_id = Column(String(64), nullable=False)
    title = Column(String(255), nullable=False)
    severity = Column(String(16), nullable=False)  # High / Medium / Low
    score = Column(Integer, nullable=False)  # 0-100
    score_breakdown = Column(Text, nullable=False)  # JSON list of {factor, points, reason}
    review_status = Column(String(32), nullable=False, default="Needs Review")
    examiner_notes = Column(Text, nullable=False, default="")

    case = relationship("Case", back_populates="findings")
    artifact = relationship("Artifact", back_populates="findings")


class IOC(Base):
    __tablename__ = "iocs"

    ioc_id = Column(String(64), primary_key=True, index=True)
    indicator_type = Column(String(32), nullable=False, index=True)  # hash / ip / domain / url / path / process
    value = Column(String(512), nullable=False, index=True)
    source = Column(String(255), nullable=False)
    confidence = Column(String(32), nullable=False)
    description = Column(Text, nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    event_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), nullable=False, index=True)
    user = Column(String(128), nullable=False)
    action = Column(String(64), nullable=False)
    timestamp = Column(String(64), nullable=False)
    details = Column(Text, nullable=False)


# ---------------------------------------------------------------------------
# Default Synthetic IOC Watchlist
# ---------------------------------------------------------------------------

DEFAULT_DEMO_IOCS: list[dict[str, str]] = [
    {
        "ioc_id": "IOC-DEMO-001",
        "indicator_type": "ip",
        "value": "185.220.101.45",
        "source": "[DEMO TEST IOC] Synthetic Threat Feed",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated external brute-force & C2 exit node IP",
    },
    {
        "ioc_id": "IOC-DEMO-002",
        "indicator_type": "ip",
        "value": "198.51.100.77",
        "source": "[DEMO TEST IOC] Synthetic Threat Feed",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated staging C2 server (TEST-NET-2)",
    },
    {
        "ioc_id": "IOC-DEMO-003",
        "indicator_type": "domain",
        "value": "update-cdn-telemetry.example",
        "source": "[DEMO TEST IOC] Synthetic DNS Watchlist",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated suspicious telemetry/C2 domain",
    },
    {
        "ioc_id": "IOC-DEMO-004",
        "indicator_type": "path",
        "value": "/tmp/.kworker_upd",
        "source": "[DEMO TEST IOC] Synthetic Endpoint Watchlist",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated hidden binary staged in /tmp",
    },
    {
        "ioc_id": "IOC-DEMO-005",
        "indicator_type": "path",
        "value": "c:\\users\\public\\svchost_upd.exe",
        "source": "[DEMO TEST IOC] Synthetic Endpoint Watchlist",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated masquerading payload in Public folder",
    },
    {
        "ioc_id": "IOC-DEMO-006",
        "indicator_type": "process",
        "value": "mimikatz.exe",
        "source": "[DEMO TEST IOC] Synthetic Process Watchlist",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated credential-dumping tool execution",
    },
    {
        "ioc_id": "IOC-DEMO-007",
        "indicator_type": "process",
        "value": "svchost_upd.exe",
        "source": "[DEMO TEST IOC] Synthetic Process Watchlist",
        "confidence": "Medium",
        "description": "[DEMO TEST IOC] Simulated masquerading svchost binary",
    },
    {
        "ioc_id": "IOC-DEMO-008",
        "indicator_type": "hash",
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "source": "[DEMO TEST IOC] Synthetic Hash Watchlist",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated flagged payload SHA-256 hash",
    },
    {
        "ioc_id": "IOC-DEMO-009",
        "indicator_type": "url",
        "value": "http://update-cdn-telemetry.example/stage2.bin",
        "source": "[DEMO TEST IOC] Synthetic URL Watchlist",
        "confidence": "High",
        "description": "[DEMO TEST IOC] Simulated payload retrieval URL",
    },
]


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------


class CaseCreate(BaseModel):
    title: str = Field(..., min_length=2, max_length=255)
    examiner: str = Field(..., min_length=1, max_length=128)
    notes: str = Field(default="", max_length=4000)


class CaseUpdate(BaseModel):
    status: Optional[str] = None
    notes: Optional[str] = Field(default=None, max_length=4000)
    examiner: str = Field(default="Lead Examiner", min_length=1, max_length=128)


class FindingReviewUpdate(BaseModel):
    review_status: str
    examiner_notes: str = Field(default="", max_length=4000)
    examiner: str = Field(default="Lead Examiner", min_length=1, max_length=128)


class IOCCreate(BaseModel):
    indicator_type: str
    value: str = Field(..., min_length=1, max_length=512)
    source: str = Field(default="Examiner Custom Watchlist", max_length=255)
    confidence: str = Field(default="High", max_length=32)
    description: str = Field(default="", max_length=1000)


class ScoreFactor(BaseModel):
    factor: str
    points: int
    reason: str


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    case_id: str
    title: str
    examiner: str
    created_at: str
    status: str
    notes: str


# ---------------------------------------------------------------------------
# Utility Functions
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_dual_timestamp(iso_ts: str) -> str:
    """Format an ISO UTC timestamp into both UTC and IST representations."""
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        utc_str = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ist_str = dt.astimezone(IST_OFFSET).strftime("%Y-%m-%d %H:%M:%S IST")
        return f"{utc_str} ({ist_str})"
    except ValueError:
        return iso_ts


def generate_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


def sanitize_filename(raw_filename: Optional[str]) -> str:
    """Sanitize uploaded filename using os.path.basename + strict regex whitelist."""
    if not raw_filename or not raw_filename.strip():
        raise HTTPException(status_code=400, detail="Missing filename.")

    normalized = raw_filename.replace("\\", "/")
    base = os.path.basename(normalized).strip()
    if not base or base in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid filename.")

    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    if not cleaned or "." not in cleaned:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported or missing file extension in '{base}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    ext = Path(cleaned).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{ext}'. Allowed extensions: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    return cleaned


def compute_sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_event_time(raw_time: Optional[str], fallback_iso: str) -> str:
    """Parse common forensic log/CSV timestamps into sortable ISO-8601 UTC."""
    if not raw_time or not str(raw_time).strip():
        return fallback_iso

    candidate = str(raw_time).strip()
    # Try standard ISO formats first
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(candidate, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass

    try:
        dt = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass

    # Syslog format e.g. "Dec  3 02:14:05"
    syslog_match = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})$", candidate)
    if syslog_match:
        current_year = datetime.now(timezone.utc).year
        try:
            dt = datetime.strptime(f"{current_year} {candidate}", "%Y %b %d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass

    return fallback_iso


def log_audit_event(
    db: Session,
    case_id: str,
    user: str,
    action: str,
    details: str,
    timestamp: Optional[str] = None,
) -> AuditEvent:
    event = AuditEvent(
        event_id=generate_id("AUD"),
        case_id=case_id,
        user=(user or "System").strip(),
        action=action,
        timestamp=timestamp or utc_now_iso(),
        details=details,
    )
    db.add(event)
    return event


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables, quarantine directory, and seed default synthetic IOCs."""
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        existing_ids = {row[0] for row in db.query(IOC.ioc_id).all()}
        for item in DEFAULT_DEMO_IOCS:
            if item["ioc_id"] not in existing_ids:
                db.add(IOC(**item))
        db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Safe Static Parsers (Inert Parsing Only - Never Execute)
# ---------------------------------------------------------------------------

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
URL_RE = re.compile(r"https?://[^\s'\",;]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|example|local|internal|ru|cn|xyz|info|biz)\b", re.IGNORECASE)
UNIX_PATH_RE = re.compile(r"(?:^|\s)(/(?:tmp|var|etc|home|opt|dev|usr|bin|sbin|root)/[^\s,;'\"]+)")
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n\s,;]+")
ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b")
SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")
PROCESS_TOKEN_RE = re.compile(r"\b([A-Za-z0-9_.-]+\.(?:exe|ps1|sh|py|bat|dll)|sshd|sudo|crontab|systemd|bash|powershell)\b", re.IGNORECASE)
REGISTRY_KEY_RE = re.compile(r"(HK(?:CU|LM|CR|U|CC)\\[^\s,;\"']+)", re.IGNORECASE)


def _extract_observables_from_text(text: str) -> dict[str, Any]:
    ips = list(dict.fromkeys(IPV4_RE.findall(text)))
    hashes = [h.lower() for h in dict.fromkeys(SHA256_RE.findall(text))]
    urls = list(dict.fromkeys(URL_RE.findall(text)))
    domains = [d.lower() for d in dict.fromkeys(DOMAIN_RE.findall(text))]
    unix_paths = [m.strip() for m in dict.fromkeys(UNIX_PATH_RE.findall(text))]
    win_paths = list(dict.fromkeys(WIN_PATH_RE.findall(text)))
    paths = list(dict.fromkeys(unix_paths + win_paths))
    processes = list(dict.fromkeys(PROCESS_TOKEN_RE.findall(text)))
    reg_keys = list(dict.fromkeys(REGISTRY_KEY_RE.findall(text)))
    return {
        "ips": ips,
        "hashes": hashes,
        "urls": urls,
        "domains": domains,
        "paths": paths,
        "processes": processes,
        "registry_keys": reg_keys,
    }


def _parse_log_file(file_path: Path, source_label: str, fallback_time: str) -> list[dict[str, Any]]:
    raw_bytes = file_path.read_bytes()
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=400, detail="Corrupt log file: binary NUL bytes detected in text log.")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Corrupt log file: invalid UTF-8 encoding ({exc}).")

    lines = text.splitlines()
    artifacts: list[dict[str, Any]] = []

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        ts_match = ISO_TS_RE.search(stripped) or SYSLOG_TS_RE.search(stripped)
        event_time = normalize_event_time(ts_match.group(0) if ts_match else None, fallback_time)
        obs = _extract_observables_from_text(stripped)
        lower = stripped.lower()

        event_subtype = "system_event"
        if "failed password" in lower or "authentication failure" in lower or "invalid user" in lower:
            event_subtype = "failed_login"
        elif "accepted password" in lower or "accepted publickey" in lower:
            event_subtype = "accepted_login"
        elif "sudo" in lower and ("command=" in lower or "user=root" in lower):
            event_subtype = "priv_esc"
        elif "crontab" in lower or "/etc/cron" in lower or "schtasks" in lower:
            event_subtype = "persistence"
        elif "encodedcommand" in lower or "powershell" in lower or "bash -c" in lower:
            event_subtype = "process_exec"

        artifact_type = "system_log"
        if obs["registry_keys"] or event_subtype == "persistence":
            artifact_type = "registry"

        if obs["ips"]:
            summary_value = f"{event_subtype}: ip={obs['ips'][0]}"
        elif obs["paths"]:
            summary_value = f"{event_subtype}: path={obs['paths'][0]}"
        elif obs["processes"]:
            summary_value = f"{event_subtype}: proc={obs['processes'][0]}"
        else:
            summary_value = stripped[:120]

        obs["event_subtype"] = event_subtype
        obs["src_ip"] = obs["ips"][0] if obs["ips"] else ""
        obs["dst_ip"] = ""

        artifacts.append(
            {
                "artifact_type": artifact_type,
                "value": summary_value[:500],
                "source_path": source_label,
                "record_offset": idx,
                "event_time": event_time,
                "raw_snippet": stripped[:2000],
                "metadata": obs,
            }
        )

    if not artifacts:
        raise HTTPException(status_code=400, detail="Corrupt or empty log file: no parseable log entries found.")
    return artifacts


def _record_to_artifact(
    rec: dict[str, Any],
    offset: int,
    source_label: str,
    fallback_time: str,
) -> dict[str, Any]:
    raw_snippet = json.dumps(rec, ensure_ascii=False)
    obs = _extract_observables_from_text(raw_snippet)

    def _pick(*keys: str) -> str:
        for k in keys:
            for rk, rv in rec.items():
                if rk and str(rk).strip().lower() == k and rv is not None and str(rv).strip():
                    return str(rv).strip()
        return ""

    raw_ts = _pick("timestamp", "event_time", "time", "datetime", "date", "ts")
    event_time = normalize_event_time(raw_ts, fallback_time)

    src_ip = _pick("src_ip", "source_ip", "client_ip", "src")
    dst_ip = _pick("dst_ip", "dest_ip", "destination_ip", "remote_ip", "dst", "ip")
    dst_port = _pick("dst_port", "dest_port", "port")
    domain = _pick("domain", "hostname", "host", "fqdn")
    url = _pick("url", "uri")
    process = _pick("process", "process_name", "proc", "command", "cmd")
    registry_key = _pick("registry_key", "reg_key", "key_path", "persistence_key")
    file_path = _pick("file_path", "path", "target_path", "exe_path")
    sha256 = _pick("sha256", "hash", "file_hash").lower()
    action = _pick("action", "event_type", "event", "status")

    for ip_val in (src_ip, dst_ip):
        if ip_val and IPV4_RE.fullmatch(ip_val) and ip_val not in obs["ips"]:
            obs["ips"].append(ip_val)
    if domain and domain.lower() not in obs["domains"]:
        obs["domains"].append(domain.lower())
    if url and url not in obs["urls"]:
        obs["urls"].append(url)
    if process and process not in obs["processes"]:
        obs["processes"].append(process)
    if file_path and file_path not in obs["paths"]:
        obs["paths"].append(file_path)
    if registry_key and registry_key not in obs["registry_keys"]:
        obs["registry_keys"].append(registry_key)
    if sha256 and SHA256_RE.fullmatch(sha256) and sha256 not in obs["hashes"]:
        obs["hashes"].append(sha256)

    obs["src_ip"] = src_ip
    obs["dst_ip"] = dst_ip
    obs["dst_port"] = dst_port
    obs["event_subtype"] = action.lower() if action else "record"

    if registry_key or any(k in (action.lower()) for k in ("persistence", "run", "startup", "schtask")):
        artifact_type = "registry"
    elif src_ip or dst_ip or domain or dst_port or url:
        artifact_type = "network"
    elif file_path or sha256:
        artifact_type = "file_meta"
    else:
        artifact_type = "system_log"

    if registry_key:
        value = f"{registry_key} -> {file_path or process or action}"
    elif dst_ip or domain:
        target = f"{dst_ip}:{dst_port}" if dst_ip and dst_port else (dst_ip or domain)
        value = f"{action or 'connection'}: {src_ip or 'host'} -> {target} ({process or domain or 'unknown'})"
    elif file_path or process:
        value = f"{action or 'event'}: {process or ''} {file_path or ''}".strip()
    else:
        value = raw_snippet[:200]

    return {
        "artifact_type": artifact_type,
        "value": value[:500],
        "source_path": source_label,
        "record_offset": offset,
        "event_time": event_time,
        "raw_snippet": raw_snippet[:2000],
        "metadata": obs,
    }


def _parse_csv_file(file_path: Path, source_label: str, fallback_time: str) -> list[dict[str, Any]]:
    raw_bytes = file_path.read_bytes()
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=400, detail="Corrupt CSV file: binary NUL bytes detected.")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Corrupt CSV file: invalid UTF-8 encoding ({exc}).")

    if not text.strip():
        raise HTTPException(status_code=400, detail="Corrupt or empty CSV file.")

    try:
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or all(not (f or "").strip() for f in reader.fieldnames):
            raise HTTPException(status_code=400, detail="Corrupt CSV file: missing valid header row.")
        rows = list(reader)
    except csv.Error as exc:
        raise HTTPException(status_code=400, detail=f"Corrupt CSV file: {exc}")

    if not rows:
        raise HTTPException(status_code=400, detail="Corrupt or empty CSV file: header has no data rows.")

    artifacts: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        if None in row:
            raise HTTPException(
                status_code=400,
                detail=f"Corrupt CSV file: malformed column count at row {idx}.",
            )
        if not any((v or "").strip() for v in row.values()):
            continue
        artifacts.append(_record_to_artifact(row, idx, source_label, fallback_time))

    if not artifacts:
        raise HTTPException(status_code=400, detail="Corrupt CSV file: no non-empty rows found.")
    return artifacts


def _parse_json_file(file_path: Path, source_label: str, fallback_time: str) -> list[dict[str, Any]]:
    raw_bytes = file_path.read_bytes()
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=400, detail="Corrupt JSON file: binary NUL bytes detected.")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Corrupt JSON file: invalid UTF-8 encoding ({exc}).")

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Corrupt JSON file: malformed JSON syntax ({exc}).")

    records: list[dict[str, Any]] = []
    if isinstance(data, list):
        if not data or not all(isinstance(item, dict) for item in data):
            raise HTTPException(
                status_code=400,
                detail="Corrupt or unsupported JSON structure: expected non-empty list of JSON objects.",
            )
        records = data
    elif isinstance(data, dict):
        extracted = None
        for key in ("events", "records", "logs", "artifacts", "connections"):
            if key in data and isinstance(data[key], list):
                extracted = data[key]
                break
        if extracted is not None:
            if not extracted or not all(isinstance(item, dict) for item in extracted):
                raise HTTPException(
                    status_code=400,
                    detail="Corrupt JSON file: event list is empty or contains non-object items.",
                )
            records = extracted
        elif data:
            records = [data]
        else:
            raise HTTPException(status_code=400, detail="Corrupt JSON file: empty JSON object.")
    else:
        raise HTTPException(
            status_code=400,
            detail="Corrupt JSON file: top-level value must be a JSON object or array of objects.",
        )

    return [_record_to_artifact(rec, idx, source_label, fallback_time) for idx, rec in enumerate(records, start=1)]


def _parse_raw_image(
    file_path: Path,
    source_label: str,
    size_bytes: int,
    sha256_initial: str,
    fallback_time: str,
) -> list[dict[str, Any]]:
    """Inspect binary/disk image magic bytes safely without executing."""
    with file_path.open("rb") as handle:
        header = handle.read(1024)

    hex_preview = header[:16].hex(" ")
    magic_label = "Raw Unrecognized Binary / Disk Image"
    if header.startswith(b"\x7fELF"):
        magic_label = "ELF Binary Header (0x7F454C46)"
    elif header.startswith(b"MZ"):
        magic_label = "PE/DOS Header (MZ)"
    elif len(header) >= 520 and header[512:520] == b"EFI PART":
        magic_label = "GPT Disk Partition Table (EFI PART)"
    elif len(header) >= 512 and header[510:512] == b"\x55\xaa":
        magic_label = "MBR Boot Sector Signature (0x55AA)"
    elif b"NTFS" in header[:64]:
        magic_label = "NTFS Volume Boot Record"
    elif header.startswith(b"%PDF"):
        magic_label = "PDF Header"

    obs = {
        "ips": [],
        "hashes": [sha256_initial.lower()],
        "urls": [],
        "domains": [],
        "paths": [],
        "processes": [],
        "registry_keys": [],
        "event_subtype": "raw_image_metadata",
        "magic_label": magic_label,
    }
    return [
        {
            "artifact_type": "file_meta",
            "value": f"RAW Image SHA256:{sha256_initial[:16]}... ({magic_label})",
            "source_path": source_label,
            "record_offset": 0,
            "event_time": fallback_time,
            "raw_snippet": f"size_bytes={size_bytes} | sha256={sha256_initial} | magic={magic_label} | header_hex={hex_preview}",
            "metadata": obs,
        }
    ]


def parse_evidence_file(
    quarantine_path: Path,
    ext: str,
    source_label: str,
    size_bytes: int,
    sha256_initial: str,
    imported_at: str,
) -> list[dict[str, Any]]:
    if ext in {".log", ".txt"}:
        return _parse_log_file(quarantine_path, source_label, imported_at)
    if ext == ".csv":
        return _parse_csv_file(quarantine_path, source_label, imported_at)
    if ext == ".json":
        return _parse_json_file(quarantine_path, source_label, imported_at)
    if ext in {".raw", ".dd", ".img"}:
        return _parse_raw_image(quarantine_path, source_label, size_bytes, sha256_initial, imported_at)
    raise HTTPException(status_code=400, detail=f"Unsupported file extension '{ext}'.")


# ---------------------------------------------------------------------------
# Explainable Prioritization Scoring Engine
# ---------------------------------------------------------------------------


def _priority_band(score: int) -> str:
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def score_case_artifacts(db: Session, case_id: str) -> list[Finding]:
    """Deterministically evaluate all artifacts in a case and persist explainable Findings."""
    # Preserve human review decisions on existing (artifact_id) findings across rescans
    prior_reviews: dict[str, tuple[str, str]] = {}
    for old in db.query(Finding).filter(Finding.case_id == case_id).all():
        prior_reviews[old.artifact_id] = (old.review_status, old.examiner_notes)
    db.query(Finding).filter(Finding.case_id == case_id).delete()
    db.flush()

    artifacts = (
        db.query(Artifact)
        .join(Evidence, Artifact.evidence_id == Evidence.evidence_id)
        .filter(Evidence.case_id == case_id)
        .order_by(Artifact.event_time.asc(), Artifact.record_offset.asc())
        .all()
    )
    if not artifacts:
        return []

    iocs = db.query(IOC).all()
    ioc_lookup: dict[str, list[IOC]] = {t: [] for t in VALID_IOC_TYPES}
    for ioc in iocs:
        ioc_lookup.setdefault(ioc.indicator_type, []).append(ioc)

    # Precompute case-wide frequency and corroboration statistics
    failed_login_counts: dict[str, int] = {}
    beacon_dest_counts: dict[str, int] = {}
    indicator_evidence_sets: dict[str, set[str]] = {}
    indicator_artifact_counts: dict[str, int] = {}

    parsed_meta: dict[str, dict[str, Any]] = {}
    for art in artifacts:
        try:
            meta = json.loads(art.metadata_json or "{}")
        except json.JSONDecodeError:
            meta = {}
        parsed_meta[art.artifact_id] = meta

        subtype = str(meta.get("event_subtype", "")).lower()
        ips = [ip.lower() for ip in meta.get("ips", [])]
        dst_ip = str(meta.get("dst_ip", "")).lower()
        dst_port = str(meta.get("dst_port", "")).strip()

        if subtype == "failed_login":
            for ip in ips:
                failed_login_counts[ip] = failed_login_counts.get(ip, 0) + 1

        if art.artifact_type == "network" and dst_ip:
            dest_key = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
            beacon_dest_counts[dest_key] = beacon_dest_counts.get(dest_key, 0) + 1
            beacon_dest_counts[dst_ip] = beacon_dest_counts.get(dst_ip, 0) + 1

        # Track shared observables for corroboration
        shared_keys: set[str] = set()
        for ip in ips:
            shared_keys.add(f"ip:{ip}")
        for dom in meta.get("domains", []):
            shared_keys.add(f"domain:{str(dom).lower()}")
        for h in meta.get("hashes", []):
            shared_keys.add(f"hash:{str(h).lower()}")
        for p in meta.get("paths", []):
            shared_keys.add(f"path:{str(p).lower()}")

        for key in shared_keys:
            indicator_evidence_sets.setdefault(key, set()).add(art.evidence_id)
            indicator_artifact_counts[key] = indicator_artifact_counts.get(key, 0) + 1

    created_findings: list[Finding] = []

    for art in artifacts:
        meta = parsed_meta[art.artifact_id]
        raw_lower = art.raw_snippet.lower()
        subtype = str(meta.get("event_subtype", "")).lower()
        factors: list[dict[str, Any]] = []
        rule_tags: list[str] = []

        # 1. Known IOC Match (+40 pts)
        matched_iocs: list[str] = []
        art_ips = {ip.lower() for ip in meta.get("ips", [])}
        art_domains = {d.lower() for d in meta.get("domains", [])}
        art_urls = {u.lower() for u in meta.get("urls", [])}
        art_paths = {p.lower() for p in meta.get("paths", [])}
        art_procs = {p.lower() for p in meta.get("processes", [])}
        art_hashes = {h.lower() for h in meta.get("hashes", [])}

        for ioc in ioc_lookup.get("ip", []):
            if ioc.value.strip().lower() in art_ips:
                matched_iocs.append(f"IP {ioc.value} ({ioc.source})")
        for ioc in ioc_lookup.get("domain", []):
            if ioc.value.strip().lower() in art_domains:
                matched_iocs.append(f"Domain {ioc.value} ({ioc.source})")
        for ioc in ioc_lookup.get("url", []):
            if ioc.value.strip().lower() in art_urls:
                matched_iocs.append(f"URL {ioc.value} ({ioc.source})")
        for ioc in ioc_lookup.get("path", []):
            val = ioc.value.strip().lower()
            if val in art_paths or val in raw_lower:
                matched_iocs.append(f"Path {ioc.value} ({ioc.source})")
        for ioc in ioc_lookup.get("process", []):
            val = ioc.value.strip().lower()
            if val in art_procs or any(val in proc for proc in art_procs):
                matched_iocs.append(f"Process {ioc.value} ({ioc.source})")
        for ioc in ioc_lookup.get("hash", []):
            if ioc.value.strip().lower() in art_hashes:
                matched_iocs.append(f"Hash {ioc.value[:16]}... ({ioc.source})")

        if matched_iocs:
            factors.append(
                {
                    "factor": "Known IOC Match",
                    "points": 40,
                    "reason": "Matched local watchlist: " + "; ".join(matched_iocs),
                }
            )
            rule_tags.append("IOC")

        # 2. Persistence-Related Artifact (+20 pts)
        reg_keys = meta.get("registry_keys", [])
        persistence_markers = (
            "\\run",
            "\\runonce",
            "\\startup",
            "crontab",
            "/etc/cron",
            "schtasks",
            "scheduled task",
            "persistence_set",
        )
        has_persistence = bool(reg_keys) or subtype == "persistence" or any(
            m in raw_lower for m in persistence_markers
        )
        if has_persistence:
            detail = reg_keys[0] if reg_keys else "Scheduled task / startup persistence mechanism"
            factors.append(
                {
                    "factor": "Persistence-Related Artifact",
                    "points": 20,
                    "reason": f"Detected persistence indicator ({detail})",
                }
            )
            rule_tags.append("PERSIST")

        # 3. Unusual Event Frequency (+15 pts)
        burst_reasons: list[str] = []
        if subtype == "failed_login":
            for ip in art_ips:
                cnt = failed_login_counts.get(ip, 0)
                if cnt >= 5:
                    burst_reasons.append(f"{cnt} failed login attempts from IP {ip}")
        dst_ip = str(meta.get("dst_ip", "")).lower()
        dst_port = str(meta.get("dst_port", "")).strip()
        if art.artifact_type == "network" and dst_ip:
            dest_key = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
            cnt = beacon_dest_counts.get(dest_key, 0)
            if cnt >= 5:
                burst_reasons.append(f"{cnt} rapid outbound connections to {dest_key}")

        if burst_reasons:
            factors.append(
                {
                    "factor": "Unusual Event Frequency",
                    "points": 15,
                    "reason": "Burst activity detected: " + "; ".join(burst_reasons),
                }
            )
            rule_tags.append("BURST")

        # 4. Rare or Unexpected Location (+10 pts)
        unusual_markers = (
            ("/tmp/", "Staging or execution in /tmp"),
            ("/dev/shm/", "Staging or execution in /dev/shm"),
            ("appdata\\local\\temp", "Staging or execution in AppData\\Local\\Temp"),
            ("\\users\\public\\", "Staging or execution in Users\\Public"),
            ("-encodedcommand", "Encoded PowerShell command (-EncodedCommand)"),
            ("-enc ", "Encoded PowerShell command (-enc)"),
            ("frombase64string", "Base64 obfuscated command execution"),
        )
        loc_reasons = [desc for marker, desc in unusual_markers if marker in raw_lower]
        if loc_reasons:
            factors.append(
                {
                    "factor": "Rare or Unexpected Location",
                    "points": 10,
                    "reason": "; ".join(dict.fromkeys(loc_reasons)),
                }
            )
            rule_tags.append("LOC")

        # 5. Corroborating Evidence (+15 pts)
        # Triggers when an indicator appears across >=2 independent evidence files OR
        # shares an observable across >=2 artifacts alongside at least one primary risk factor.
        corroborated_keys: list[str] = []
        candidate_keys = (
            [f"ip:{ip}" for ip in art_ips]
            + [f"domain:{d}" for d in art_domains]
            + [f"hash:{h}" for h in art_hashes]
            + [f"path:{p}" for p in art_paths]
        )
        for key in candidate_keys:
            ev_count = len(indicator_evidence_sets.get(key, set()))
            art_count = indicator_artifact_counts.get(key, 0)
            if ev_count >= 2 or (factors and art_count >= 2):
                corroborated_keys.append(f"{key} (artifacts={art_count}, files={ev_count})")

        if corroborated_keys and (factors or any("files=2" in c or "files=3" in c for c in corroborated_keys)):
            factors.append(
                {
                    "factor": "Corroborating Evidence",
                    "points": 15,
                    "reason": "Shared indicator across multiple artifacts: " + ", ".join(corroborated_keys[:3]),
                }
            )
            rule_tags.append("CORR")

        if not factors:
            continue

        total_score = min(100, sum(int(f["points"]) for f in factors))
        severity = _priority_band(total_score)
        rule_id = "RULE-" + "-".join(rule_tags)
        primary_factor = factors[0]["factor"]
        title = f"[Advisory] {primary_factor}: {art.value[:110]}"

        prev_status, prev_notes = prior_reviews.get(art.artifact_id, ("Needs Review", ""))

        finding = Finding(
            finding_id=generate_id("FND"),
            case_id=case_id,
            artifact_id=art.artifact_id,
            rule_id=rule_id,
            title=title[:255],
            severity=severity,
            score=total_score,
            score_breakdown=json.dumps(factors),
            review_status=prev_status,
            examiner_notes=prev_notes,
        )
        db.add(finding)
        created_findings.append(finding)

    db.flush()
    return created_findings


# ---------------------------------------------------------------------------
# Evidence Ingestion Helper (Shared by Upload Endpoint & Demo Seeder)
# ---------------------------------------------------------------------------


def ingest_evidence_bytes(
    db: Session,
    case: Case,
    raw_filename: str,
    content_stream: Any,
    source: str,
    examiner: str,
) -> dict[str, Any]:
    clean_name = sanitize_filename(raw_filename)
    ext = Path(clean_name).suffix.lower()
    evidence_id = generate_id("EVD")
    imported_at = utc_now_iso()

    case_q_dir = QUARANTINE_DIR / case.case_id
    case_q_dir.mkdir(parents=True, exist_ok=True)
    quarantine_path = case_q_dir / f"{evidence_id}_{clean_name}"

    # Ensure path stays strictly inside QUARANTINE_DIR
    resolved_q = quarantine_path.resolve()
    if not str(resolved_q).startswith(str(QUARANTINE_DIR.resolve())):
        raise HTTPException(status_code=400, detail="Path traversal blocked.")

    size_bytes = 0
    stream_hash = hashlib.sha256()

    try:
        with quarantine_path.open("wb") as out_file:
            while True:
                chunk = content_stream.read(65536)
                if not chunk:
                    break
                size_bytes += len(chunk)
                if size_bytes > MAX_FILE_SIZE_BYTES:
                    raise HTTPException(
                        status_code=400,
                        detail=f"File '{clean_name}' exceeds maximum allowed size of 25 MB.",
                    )
                stream_hash.update(chunk)
                out_file.write(chunk)

        if size_bytes == 0:
            raise HTTPException(
                status_code=400,
                detail=f"Empty file '{clean_name}' rejected (0 bytes).",
            )

        # Immediately enforce read-only quarantine permissions (0444)
        os.chmod(quarantine_path, 0o444)
        sha256_initial = compute_sha256_file(quarantine_path)
        if sha256_initial != stream_hash.hexdigest():
            raise HTTPException(status_code=500, detail="Initial SHA-256 verification failed during ingestion.")

        # Safe static parsing (read-only)
        parsed_artifacts = parse_evidence_file(
            quarantine_path=quarantine_path,
            ext=ext,
            source_label=source or clean_name,
            size_bytes=size_bytes,
            sha256_initial=sha256_initial,
            imported_at=imported_at,
        )

        # Post-scan SHA-256 re-verification
        sha256_post_scan = compute_sha256_file(quarantine_path)
        integrity_status = "Verified" if sha256_initial == sha256_post_scan else "Mismatch"

    except HTTPException:
        if quarantine_path.exists():
            try:
                os.chmod(quarantine_path, 0o644)
                quarantine_path.unlink()
            except OSError:
                pass
        raise
    except Exception as exc:
        if quarantine_path.exists():
            try:
                os.chmod(quarantine_path, 0o644)
                quarantine_path.unlink()
            except OSError:
                pass
        raise HTTPException(status_code=400, detail=f"Failed to ingest evidence safely: {exc}")

    evidence = Evidence(
        evidence_id=evidence_id,
        case_id=case.case_id,
        name=clean_name,
        file_type=ext.lstrip("."),
        size_bytes=size_bytes,
        source=source.strip() or clean_name,
        sha256_initial=sha256_initial,
        sha256_post_scan=sha256_post_scan,
        imported_at=imported_at,
        integrity_status=integrity_status,
        quarantine_path=str(resolved_q),
    )
    db.add(evidence)
    db.flush()

    for item in parsed_artifacts:
        artifact = Artifact(
            artifact_id=generate_id("ART"),
            evidence_id=evidence.evidence_id,
            artifact_type=item["artifact_type"],
            value=item["value"],
            source_path=item["source_path"],
            record_offset=item["record_offset"],
            event_time=item["event_time"],
            raw_snippet=item["raw_snippet"],
            metadata_json=json.dumps(item["metadata"]),
        )
        db.add(artifact)

    log_audit_event(
        db,
        case_id=case.case_id,
        user=examiner,
        action="EVIDENCE_IMPORTED",
        details=(
            f"Imported '{clean_name}' ({size_bytes} bytes, type={evidence.file_type}) "
            f"to read-only quarantine (0444). Initial SHA-256: {sha256_initial}"
        ),
    )
    log_audit_event(
        db,
        case_id=case.case_id,
        user=examiner,
        action="HASH_VERIFIED",
        details=(
            f"Post-scan hash check for '{clean_name}': {integrity_status} "
            f"(initial={sha256_initial}, post_scan={sha256_post_scan})"
        ),
    )

    findings = score_case_artifacts(db, case.case_id)
    log_audit_event(
        db,
        case_id=case.case_id,
        user=examiner,
        action="SCAN_EXECUTED",
        details=(
            f"Static triage scan completed for '{clean_name}': "
            f"{len(parsed_artifacts)} artifacts extracted, {len(findings)} total case triage alerts."
        ),
    )

    db.commit()
    db.refresh(evidence)

    return {
        "evidence": _serialize_evidence(evidence),
        "artifacts_extracted": len(parsed_artifacts),
        "case_findings_total": len(findings),
    }


# ---------------------------------------------------------------------------
# Serialization & Case Summary Helpers
# ---------------------------------------------------------------------------


def _serialize_evidence(ev: Evidence) -> dict[str, Any]:
    return {
        "evidence_id": ev.evidence_id,
        "case_id": ev.case_id,
        "name": ev.name,
        "file_type": ev.file_type,
        "size_bytes": ev.size_bytes,
        "source": ev.source,
        "sha256_initial": ev.sha256_initial,
        "sha256_post_scan": ev.sha256_post_scan,
        "imported_at": ev.imported_at,
        "imported_at_display": format_dual_timestamp(ev.imported_at),
        "integrity_status": ev.integrity_status,
        "quarantine_path": ev.quarantine_path,
    }


def _serialize_artifact(art: Artifact, evidence_name: Optional[str] = None) -> dict[str, Any]:
    try:
        meta = json.loads(art.metadata_json or "{}")
    except json.JSONDecodeError:
        meta = {}
    return {
        "artifact_id": art.artifact_id,
        "evidence_id": art.evidence_id,
        "evidence_name": evidence_name or "",
        "artifact_type": art.artifact_type,
        "value": art.value,
        "source_path": art.source_path,
        "record_offset": art.record_offset,
        "event_time": art.event_time,
        "event_time_display": format_dual_timestamp(art.event_time),
        "raw_snippet": art.raw_snippet,
        "metadata": meta,
    }


def _serialize_finding(
    f: Finding,
    art: Optional[Artifact] = None,
    ev: Optional[Evidence] = None,
) -> dict[str, Any]:
    try:
        breakdown = json.loads(f.score_breakdown or "[]")
    except json.JSONDecodeError:
        breakdown = []
    return {
        "finding_id": f.finding_id,
        "case_id": f.case_id,
        "artifact_id": f.artifact_id,
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity,
        "score": f.score,
        "score_breakdown": breakdown,
        "review_status": f.review_status,
        "examiner_notes": f.examiner_notes,
        "advisory_note": ADVISORY_DISCLAIMER,
        "artifact": _serialize_artifact(art, ev.name if ev else None) if art else None,
        "evidence_name": ev.name if ev else None,
        "evidence_sha256": ev.sha256_post_scan if ev else None,
    }


def _compute_case_kpis(db: Session, case_id: str) -> dict[str, Any]:
    evidence_count = db.query(Evidence).filter(Evidence.case_id == case_id).count()
    artifact_count = (
        db.query(Artifact)
        .join(Evidence, Artifact.evidence_id == Evidence.evidence_id)
        .filter(Evidence.case_id == case_id)
        .count()
    )
    findings = db.query(Finding).filter(Finding.case_id == case_id).all()
    high_count = sum(1 for f in findings if f.severity == "High")
    medium_count = sum(1 for f in findings if f.severity == "Medium")
    low_count = sum(1 for f in findings if f.severity == "Low")
    needs_review = sum(1 for f in findings if f.review_status == "Needs Review")
    confirmed = sum(1 for f in findings if f.review_status == "Confirmed")
    verified_evidence = (
        db.query(Evidence)
        .filter(Evidence.case_id == case_id, Evidence.integrity_status == "Verified")
        .count()
    )
    return {
        "total_evidence": evidence_count,
        "verified_evidence": verified_evidence,
        "total_artifacts": artifact_count,
        "total_findings": len(findings),
        "high_alerts": high_count,
        "medium_alerts": medium_count,
        "low_alerts": low_count,
        "needs_review": needs_review,
        "confirmed_findings": confirmed,
    }


def _get_case_or_404(db: Session, case_id: str) -> Case:
    case = db.query(Case).filter(Case.case_id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail=f"Case '{case_id}' not found.")
    return case


# ---------------------------------------------------------------------------
# FastAPI App Initialization
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=TOOL_FULL_NAME,
    description="Digital Forensic Triage Tool for rapid read-only evidence analysis and reporting",
    version="1.0.0",
    lifespan=lifespan,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# UI & Health Routes
# ---------------------------------------------------------------------------


@app.get("/", include_in_schema=False)
def serve_ui():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="UI static/index.html not found.")
    return FileResponse(str(index_path))


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "tool": TOOL_FULL_NAME,
        "external_network_calls": False,
        "timestamp": utc_now_iso(),
    }


# ---------------------------------------------------------------------------
# Case Management Routes
# ---------------------------------------------------------------------------


@app.get("/api/cases")
def list_cases(db: Session = Depends(get_db)):
    cases = db.query(Case).order_by(Case.created_at.desc()).all()
    return [
        {
            "case_id": c.case_id,
            "title": c.title,
            "examiner": c.examiner,
            "created_at": c.created_at,
            "created_at_display": format_dual_timestamp(c.created_at),
            "status": c.status,
            "notes": c.notes,
            "kpis": _compute_case_kpis(db, c.case_id),
        }
        for c in cases
    ]


@app.post("/api/cases", status_code=201)
def create_case(payload: CaseCreate, db: Session = Depends(get_db)):
    case = Case(
        case_id=generate_id("CASE"),
        title=payload.title.strip(),
        examiner=payload.examiner.strip(),
        created_at=utc_now_iso(),
        status="Open",
        notes=payload.notes.strip(),
    )
    db.add(case)
    log_audit_event(
        db,
        case_id=case.case_id,
        user=case.examiner,
        action="CASE_CREATED",
        details=f"Case '{case.title}' created by examiner '{case.examiner}'.",
    )
    db.commit()
    db.refresh(case)
    return {
        "case_id": case.case_id,
        "title": case.title,
        "examiner": case.examiner,
        "created_at": case.created_at,
        "created_at_display": format_dual_timestamp(case.created_at),
        "status": case.status,
        "notes": case.notes,
        "kpis": _compute_case_kpis(db, case.case_id),
    }


@app.get("/api/cases/{case_id}")
def get_case_detail(case_id: str, db: Session = Depends(get_db)):
    case = _get_case_or_404(db, case_id)
    return {
        "case_id": case.case_id,
        "title": case.title,
        "examiner": case.examiner,
        "created_at": case.created_at,
        "created_at_display": format_dual_timestamp(case.created_at),
        "status": case.status,
        "notes": case.notes,
        "kpis": _compute_case_kpis(db, case.case_id),
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
        "hash_integrity_note": HASH_INTEGRITY_NOTE,
    }


@app.patch("/api/cases/{case_id}")
def update_case(case_id: str, payload: CaseUpdate, db: Session = Depends(get_db)):
    case = _get_case_or_404(db, case_id)
    changes: list[str] = []
    if payload.status is not None:
        if payload.status not in VALID_CASE_STATUSES:
            raise HTTPException(status_code=400, detail=f"Invalid case status '{payload.status}'.")
        case.status = payload.status
        changes.append(f"status={payload.status}")
    if payload.notes is not None:
        case.notes = payload.notes.strip()
        changes.append("notes updated")

    if changes:
        log_audit_event(
            db,
            case_id=case.case_id,
            user=payload.examiner,
            action="CASE_UPDATED",
            details="Updated case: " + ", ".join(changes),
        )
    db.commit()
    db.refresh(case)
    return {
        "case_id": case.case_id,
        "title": case.title,
        "examiner": case.examiner,
        "created_at": case.created_at,
        "status": case.status,
        "notes": case.notes,
        "kpis": _compute_case_kpis(db, case.case_id),
    }


# ---------------------------------------------------------------------------
# Evidence, Artifacts, Findings, Timeline, Audit Routes
# ---------------------------------------------------------------------------


@app.post("/api/cases/{case_id}/evidence", status_code=201)
def upload_evidence(
    case_id: str,
    file: UploadFile = File(...),
    source: str = Form(default="Uploaded Evidence"),
    examiner: str = Form(default="Lead Examiner"),
    db: Session = Depends(get_db),
):
    case = _get_case_or_404(db, case_id)
    return ingest_evidence_bytes(
        db=db,
        case=case,
        raw_filename=file.filename or "",
        content_stream=file.file,
        source=source,
        examiner=examiner,
    )


@app.get("/api/cases/{case_id}/evidence")
def list_evidence(case_id: str, db: Session = Depends(get_db)):
    _get_case_or_404(db, case_id)
    items = (
        db.query(Evidence)
        .filter(Evidence.case_id == case_id)
        .order_by(Evidence.imported_at.desc())
        .all()
    )
    return [_serialize_evidence(ev) for ev in items]


@app.get("/api/cases/{case_id}/artifacts")
def list_artifacts(
    case_id: str,
    artifact_type: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    _get_case_or_404(db, case_id)
    rows = (
        db.query(Artifact, Evidence.name)
        .join(Evidence, Artifact.evidence_id == Evidence.evidence_id)
        .filter(Evidence.case_id == case_id)
        .order_by(Artifact.event_time.asc(), Artifact.record_offset.asc())
        .all()
    )
    results = []
    kw = q.strip().lower() if q else None
    for art, ev_name in rows:
        if artifact_type and art.artifact_type != artifact_type:
            continue
        if kw and kw not in art.value.lower() and kw not in art.raw_snippet.lower() and kw not in ev_name.lower():
            continue
        results.append(_serialize_artifact(art, ev_name))
    return results


@app.post("/api/cases/{case_id}/scan")
def rescan_case(
    case_id: str,
    examiner: str = Query(default="Lead Examiner"),
    db: Session = Depends(get_db),
):
    case = _get_case_or_404(db, case_id)
    evidence_items = db.query(Evidence).filter(Evidence.case_id == case_id).all()
    for ev in evidence_items:
        q_path = Path(ev.quarantine_path)
        if q_path.exists():
            current_hash = compute_sha256_file(q_path)
            ev.sha256_post_scan = current_hash
            ev.integrity_status = "Verified" if current_hash == ev.sha256_initial else "Mismatch"
            log_audit_event(
                db,
                case_id=case_id,
                user=examiner,
                action="HASH_VERIFIED",
                details=f"Re-verified '{ev.name}': {ev.integrity_status} ({current_hash})",
            )

    findings = score_case_artifacts(db, case_id)
    log_audit_event(
        db,
        case_id=case_id,
        user=examiner,
        action="SCAN_EXECUTED",
        details=f"Manual triage rescan executed across {len(evidence_items)} evidence items -> {len(findings)} findings.",
    )
    db.commit()
    return {
        "case_id": case_id,
        "findings_count": len(findings),
        "kpis": _compute_case_kpis(db, case_id),
    }


@app.get("/api/cases/{case_id}/findings")
def list_findings(
    case_id: str,
    severity: Optional[str] = Query(default=None),
    artifact_type: Optional[str] = Query(default=None),
    review_status: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    _get_case_or_404(db, case_id)
    rows = (
        db.query(Finding, Artifact, Evidence)
        .join(Artifact, Finding.artifact_id == Artifact.artifact_id)
        .join(Evidence, Artifact.evidence_id == Evidence.evidence_id)
        .filter(Finding.case_id == case_id)
        .order_by(Finding.score.desc(), Artifact.event_time.asc())
        .all()
    )

    kw = q.strip().lower() if q else None
    results = []
    for f, art, ev in rows:
        if severity and f.severity.lower() != severity.strip().lower():
            continue
        if artifact_type and art.artifact_type != artifact_type:
            continue
        if review_status and f.review_status != review_status:
            continue
        if kw:
            haystack = " ".join(
                [
                    f.title,
                    f.rule_id,
                    f.score_breakdown,
                    f.examiner_notes,
                    art.value,
                    art.raw_snippet,
                    ev.name,
                ]
            ).lower()
            if kw not in haystack:
                continue
        results.append(_serialize_finding(f, art, ev))
    return results


@app.patch("/api/findings/{finding_id}")
def review_finding(
    finding_id: str,
    payload: FindingReviewUpdate,
    db: Session = Depends(get_db),
):
    finding = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")

    if payload.review_status not in VALID_REVIEW_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid review_status '{payload.review_status}'. Allowed: {', '.join(sorted(VALID_REVIEW_STATUSES))}",
        )

    old_status = finding.review_status
    finding.review_status = payload.review_status
    finding.examiner_notes = payload.examiner_notes.strip()

    log_audit_event(
        db,
        case_id=finding.case_id,
        user=payload.examiner,
        action="FINDING_REVIEWED",
        details=(
            f"Finding {finding.finding_id} status changed {old_status} -> {finding.review_status}. "
            f"Notes: {finding.examiner_notes or '(none)'}"
        ),
    )
    db.commit()
    db.refresh(finding)

    art = db.query(Artifact).filter(Artifact.artifact_id == finding.artifact_id).first()
    ev = db.query(Evidence).filter(Evidence.evidence_id == art.evidence_id).first() if art else None
    return _serialize_finding(finding, art, ev)


@app.get("/api/cases/{case_id}/timeline")
def get_case_timeline(
    case_id: str,
    severity: Optional[str] = Query(default=None),
    artifact_type: Optional[str] = Query(default=None),
    start_time: Optional[str] = Query(default=None),
    end_time: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    _get_case_or_404(db, case_id)
    rows = (
        db.query(Artifact, Evidence)
        .join(Evidence, Artifact.evidence_id == Evidence.evidence_id)
        .filter(Evidence.case_id == case_id)
        .order_by(Artifact.event_time.asc(), Artifact.record_offset.asc())
        .all()
    )

    findings_by_art: dict[str, Finding] = {
        f.artifact_id: f for f in db.query(Finding).filter(Finding.case_id == case_id).all()
    }

    timeline: list[dict[str, Any]] = []
    for art, ev in rows:
        if artifact_type and art.artifact_type != artifact_type:
            continue
        if start_time and art.event_time < start_time:
            continue
        if end_time and art.event_time > end_time:
            continue

        linked = findings_by_art.get(art.artifact_id)
        sev = linked.severity if linked else "Observed"
        if severity:
            if severity.lower() == "observed" and linked is not None:
                continue
            if severity.lower() != "observed" and (not linked or linked.severity.lower() != severity.lower()):
                continue

        timeline.append(
            {
                "artifact_id": art.artifact_id,
                "event_time": art.event_time,
                "event_time_display": format_dual_timestamp(art.event_time),
                "artifact_type": art.artifact_type,
                "evidence_id": ev.evidence_id,
                "evidence_name": ev.name,
                "source_path": art.source_path,
                "record_offset": art.record_offset,
                "value": art.value,
                "raw_snippet": art.raw_snippet,
                "severity": sev,
                "score": linked.score if linked else 0,
                "finding_id": linked.finding_id if linked else None,
                "review_status": linked.review_status if linked else None,
                "is_alert": linked is not None,
            }
        )
    return timeline


@app.get("/api/cases/{case_id}/audit")
def get_case_audit(case_id: str, db: Session = Depends(get_db)):
    _get_case_or_404(db, case_id)
    events = (
        db.query(AuditEvent)
        .filter(AuditEvent.case_id == case_id)
        .order_by(AuditEvent.timestamp.asc(), AuditEvent.event_id.asc())
        .all()
    )
    return [
        {
            "event_id": e.event_id,
            "case_id": e.case_id,
            "user": e.user,
            "action": e.action,
            "timestamp": e.timestamp,
            "timestamp_display": format_dual_timestamp(e.timestamp),
            "details": e.details,
        }
        for e in events
    ]


# ---------------------------------------------------------------------------
# IOC Watchlist Routes
# ---------------------------------------------------------------------------


@app.get("/api/iocs")
def list_iocs(db: Session = Depends(get_db)):
    items = db.query(IOC).order_by(IOC.ioc_id.asc()).all()
    return [
        {
            "ioc_id": i.ioc_id,
            "indicator_type": i.indicator_type,
            "value": i.value,
            "source": i.source,
            "confidence": i.confidence,
            "description": i.description,
        }
        for i in items
    ]


@app.post("/api/iocs", status_code=201)
def add_ioc(payload: IOCCreate, db: Session = Depends(get_db)):
    itype = payload.indicator_type.strip().lower()
    if itype not in VALID_IOC_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid indicator_type '{itype}'. Allowed: {', '.join(sorted(VALID_IOC_TYPES))}",
        )
    ioc = IOC(
        ioc_id=generate_id("IOC"),
        indicator_type=itype,
        value=payload.value.strip(),
        source=payload.source.strip(),
        confidence=payload.confidence.strip(),
        description=payload.description.strip(),
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return {
        "ioc_id": ioc.ioc_id,
        "indicator_type": ioc.indicator_type,
        "value": ioc.value,
        "source": ioc.source,
        "confidence": ioc.confidence,
        "description": ioc.description,
    }


# ---------------------------------------------------------------------------
# Demo Seeder Route
# ---------------------------------------------------------------------------


@app.post("/api/demo/seed", status_code=201)
def seed_demo_incident(
    examiner: str = Query(default="RAALE Responder"),
    db: Session = Depends(get_db),
):
    """Create a demo incident case and ingest bundled sample_evidence files read-only."""
    init_db()

    demo_files = [
        ("auth_incident.log", "Linux Host /var/log/auth.log"),
        ("network_connections.csv", "EDR Network & Registry Telemetry"),
        ("benign_activity.log", "Baseline Syslog Activity"),
    ]
    for fname, _src in demo_files:
        fpath = SAMPLE_EVIDENCE_DIR / fname
        if not fpath.exists():
            raise HTTPException(status_code=500, detail=f"Bundled sample file missing: {fpath}")

    case = Case(
        case_id=generate_id("CASE"),
        title="Demo Incident: SSH Brute-Force, Staged Payload & Persistence",
        examiner=examiner.strip() or "RAALE Responder",
        created_at=utc_now_iso(),
        status="In Review",
        notes=(
            "Automated demo incident seeded from sample_evidence/ using local "
            "[DEMO TEST IOC] watchlist. Read-only quarantine and SHA-256 verification active."
        ),
    )
    db.add(case)
    log_audit_event(
        db,
        case_id=case.case_id,
        user=case.examiner,
        action="CASE_CREATED",
        details=f"Demo incident case '{case.title}' created.",
    )
    db.commit()
    db.refresh(case)

    ingested = []
    for fname, src_label in demo_files:
        fpath = SAMPLE_EVIDENCE_DIR / fname
        with fpath.open("rb") as stream:
            res = ingest_evidence_bytes(
                db=db,
                case=case,
                raw_filename=fname,
                content_stream=stream,
                source=src_label,
                examiner=case.examiner,
            )
            ingested.append(res)

    kpis = _compute_case_kpis(db, case.case_id)
    return {
        "case_id": case.case_id,
        "title": case.title,
        "examiner": case.examiner,
        "kpis": kpis,
        "ingested_files": [item["evidence"]["name"] for item in ingested],
    }


# ---------------------------------------------------------------------------
# Report Exports (PDF, JSON, CSV)
# ---------------------------------------------------------------------------


def _gather_report_bundle(db: Session, case_id: str, export_format: str, examiner: str) -> dict[str, Any]:
    case = _get_case_or_404(db, case_id)
    generated_at = utc_now_iso()

    log_audit_event(
        db,
        case_id=case_id,
        user=examiner,
        action="REPORT_EXPORTED",
        details=f"Exported forensic triage report in {export_format.upper()} format.",
    )
    db.commit()

    evidence_rows = (
        db.query(Evidence)
        .filter(Evidence.case_id == case_id)
        .order_by(Evidence.imported_at.asc())
        .all()
    )
    artifact_rows = (
        db.query(Artifact, Evidence)
        .join(Evidence, Artifact.evidence_id == Evidence.evidence_id)
        .filter(Evidence.case_id == case_id)
        .order_by(Artifact.event_time.asc(), Artifact.record_offset.asc())
        .all()
    )
    finding_rows = (
        db.query(Finding, Artifact, Evidence)
        .join(Artifact, Finding.artifact_id == Artifact.artifact_id)
        .join(Evidence, Artifact.evidence_id == Evidence.evidence_id)
        .filter(Finding.case_id == case_id)
        .order_by(Finding.score.desc(), Artifact.event_time.asc())
        .all()
    )
    audit_rows = (
        db.query(AuditEvent)
        .filter(AuditEvent.case_id == case_id)
        .order_by(AuditEvent.timestamp.asc(), AuditEvent.event_id.asc())
        .all()
    )

    scope_desc = (
        f"Static, read-only forensic triage across {len(evidence_rows)} quarantined evidence item(s) "
        f"and {len(artifact_rows)} extracted raw artifact(s) evaluated against local deterministic heuristics "
        f"and synthetic/configured IOC watchlist (zero external network calls)."
    )

    return {
        "tool": TOOL_FULL_NAME,
        "generated_at": generated_at,
        "generated_at_display": format_dual_timestamp(generated_at),
        "analysis_scope": scope_desc,
        "limitations_and_hash_integrity_note": HASH_INTEGRITY_NOTE,
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
        "case": {
            "case_id": case.case_id,
            "title": case.title,
            "examiner": case.examiner,
            "created_at": case.created_at,
            "created_at_display": format_dual_timestamp(case.created_at),
            "status": case.status,
            "notes": case.notes,
        },
        "summary": _compute_case_kpis(db, case_id),
        "evidence": [_serialize_evidence(ev) for ev in evidence_rows],
        "observed_raw_facts": [_serialize_artifact(art, ev.name) for art, ev in artifact_rows],
        "heuristic_triage_alerts": [_serialize_finding(f, art, ev) for f, art, ev in finding_rows],
        "audit_trail": [
            {
                "event_id": a.event_id,
                "case_id": a.case_id,
                "user": a.user,
                "action": a.action,
                "timestamp": a.timestamp,
                "timestamp_display": format_dual_timestamp(a.timestamp),
                "details": a.details,
            }
            for a in audit_rows
        ],
    }


@app.get("/api/cases/{case_id}/export/json")
def export_case_json(
    case_id: str,
    examiner: str = Query(default="Lead Examiner"),
    db: Session = Depends(get_db),
):
    bundle = _gather_report_bundle(db, case_id, "json", examiner)
    payload = json.dumps(bundle, indent=2, ensure_ascii=False)
    return Response(
        content=payload,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{case_id}_triage_report.json"'},
    )


@app.get("/api/cases/{case_id}/export/csv")
def export_case_csv(
    case_id: str,
    examiner: str = Query(default="Lead Examiner"),
    db: Session = Depends(get_db),
):
    bundle = _gather_report_bundle(db, case_id, "csv", examiner)
    output = io.StringIO()
    writer = csv.writer(output)

    # Structured forensic report metadata header rows
    writer.writerow(["# Tool", bundle["tool"]])
    writer.writerow(["# Report Generated At", bundle["generated_at_display"]])
    writer.writerow(["# Case ID", bundle["case"]["case_id"]])
    writer.writerow(["# Case Title", bundle["case"]["title"]])
    writer.writerow(["# Examiner", bundle["case"]["examiner"]])
    writer.writerow(["# Analysis Scope", bundle["analysis_scope"]])
    for ev in bundle["evidence"]:
        writer.writerow(
            [
                "# Evidence SHA-256",
                f"{ev['name']} | initial={ev['sha256_initial']} | post_scan={ev['sha256_post_scan']} | status={ev['integrity_status']}",
            ]
        )
    writer.writerow(["# Limitations & Hash Integrity Note", bundle["limitations_and_hash_integrity_note"]])
    writer.writerow(["# Advisory Disclaimer", bundle["advisory_disclaimer"]])
    writer.writerow([])

    writer.writerow(
        [
            "record_category",
            "id",
            "severity",
            "score",
            "rule_id",
            "title_or_artifact_type",
            "review_status",
            "event_time_utc",
            "evidence_name",
            "evidence_sha256",
            "record_offset",
            "value",
            "score_breakdown",
            "examiner_notes",
            "raw_snippet",
        ]
    )

    ev_hash_map = {ev["evidence_id"]: ev["sha256_post_scan"] for ev in bundle["evidence"]}

    for alert in bundle["heuristic_triage_alerts"]:
        art = alert.get("artifact") or {}
        breakdown_str = "; ".join(
            f"{b['factor']} (+{b['points']}): {b['reason']}" for b in alert.get("score_breakdown", [])
        )
        writer.writerow(
            [
                "HEURISTIC_TRIAGE_ALERT",
                alert["finding_id"],
                alert["severity"],
                alert["score"],
                alert["rule_id"],
                alert["title"],
                alert["review_status"],
                art.get("event_time", ""),
                alert.get("evidence_name", ""),
                alert.get("evidence_sha256", ""),
                art.get("record_offset", ""),
                art.get("value", ""),
                breakdown_str,
                alert.get("examiner_notes", ""),
                art.get("raw_snippet", ""),
            ]
        )

    for fact in bundle["observed_raw_facts"]:
        writer.writerow(
            [
                "OBSERVED_RAW_FACT",
                fact["artifact_id"],
                "Observed",
                0,
                "RAW_EXTRACTION",
                fact["artifact_type"],
                "N/A",
                fact["event_time"],
                fact.get("evidence_name", ""),
                ev_hash_map.get(fact["evidence_id"], ""),
                fact["record_offset"],
                fact["value"],
                "",
                "",
                fact["raw_snippet"],
            ]
        )

    return Response(
        content=output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{case_id}_triage_report.csv"'},
    )


@app.get("/api/cases/{case_id}/export/pdf")
def export_case_pdf(
    case_id: str,
    examiner: str = Query(default="Lead Examiner"),
    db: Session = Depends(get_db),
):
    bundle = _gather_report_bundle(db, case_id, "pdf", examiner)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"{bundle['tool']} Report - {case_id}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=16,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "BodySmall",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=11,
    )
    note_style = ParagraphStyle(
        "DisclaimerBox",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=11,
        backColor=colors.HexColor("#fef3c7"),
        borderColor=colors.HexColor("#d97706"),
        borderWidth=0.6,
        borderPadding=6,
    )

    def _p(txt: Any) -> Paragraph:
        safe = (
            str(txt or "")
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        return Paragraph(safe, body_style)

    story: list[Any] = []
    story.append(Paragraph(f"{bundle['tool']} — Digital Forensic Triage Report", title_style))
    story.append(
        _p(
            f"<b>Generated:</b> {bundle['generated_at_display']} &nbsp;|&nbsp; "
            f"<b>Case ID:</b> {bundle['case']['case_id']} &nbsp;|&nbsp; "
            f"<b>Examiner:</b> {bundle['case']['examiner']}"
        )
    )
    story.append(Spacer(1, 8))

    # Mandatory Limitations & Hash Integrity Note
    story.append(
        Paragraph(
            f"<b>Limitations &amp; Hash Integrity Note:</b> {bundle['limitations_and_hash_integrity_note']}<br/>"
            f"<b>Advisory Disclaimer:</b> {bundle['advisory_disclaimer']}",
            note_style,
        )
    )
    story.append(Spacer(1, 10))

    # Case & Scope Summary
    story.append(Paragraph("1. Case Metadata &amp; Analysis Scope", h2_style))
    case_meta_table = Table(
        [
            [_p("<b>Case Title</b>"), _p(bundle["case"]["title"])],
            [_p("<b>Status</b>"), _p(bundle["case"]["status"])],
            [_p("<b>Created At</b>"), _p(bundle["case"]["created_at_display"])],
            [_p("<b>Analysis Scope</b>"), _p(bundle["analysis_scope"])],
            [
                _p("<b>Triage Summary</b>"),
                _p(
                    f"Evidence: {bundle['summary']['total_evidence']} | "
                    f"Observed Artifacts: {bundle['summary']['total_artifacts']} | "
                    f"Alerts (H/M/L): {bundle['summary']['high_alerts']}/"
                    f"{bundle['summary']['medium_alerts']}/{bundle['summary']['low_alerts']}"
                ),
            ],
        ],
        colWidths=[1.5 * inch, 5.8 * inch],
    )
    case_meta_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(case_meta_table)
    story.append(Spacer(1, 8))

    # Evidence Inventory
    story.append(Paragraph("2. Evidence Inventory &amp; SHA-256 Integrity Verification", h2_style))
    ev_rows = [[_p("<b>File</b>"), _p("<b>Type / Size</b>"), _p("<b>Initial SHA-256</b>"), _p("<b>Post-Scan SHA-256</b>"), _p("<b>Status</b>")]]
    for ev in bundle["evidence"]:
        ev_rows.append(
            [
                _p(f"{ev['name']}<br/><i>{ev['source']}</i>"),
                _p(f"{ev['file_type']} / {ev['size_bytes']} B"),
                _p(ev["sha256_initial"]),
                _p(ev["sha256_post_scan"]),
                _p(ev["integrity_status"]),
            ]
        )
    ev_table = Table(ev_rows, colWidths=[1.45 * inch, 0.9 * inch, 2.1 * inch, 2.1 * inch, 0.75 * inch])
    ev_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(ev_table)
    story.append(Spacer(1, 8))

    # Heuristic / Triage Alerts
    story.append(Paragraph("3. Heuristic / Triage Alerts (Advisory — Human Verification Required)", h2_style))
    if bundle["heuristic_triage_alerts"]:
        alert_rows = [[_p("<b>Severity / Score</b>"), _p("<b>Alert &amp; Rule</b>"), _p("<b>Score Breakdown</b>"), _p("<b>Review</b>")]]
        for alert in bundle["heuristic_triage_alerts"]:
            art = alert.get("artifact") or {}
            bd_text = "<br/>".join(
                f"+{b['points']} {b['factor']}: {b['reason']}" for b in alert.get("score_breakdown", [])
            )
            alert_rows.append(
                [
                    _p(f"<b>{alert['severity']}</b> ({alert['score']}/100)"),
                    _p(
                        f"<b>{alert['title']}</b><br/>Rule: {alert['rule_id']}<br/>"
                        f"Source: {alert.get('evidence_name', '')} @ offset {art.get('record_offset', '')}"
                    ),
                    _p(bd_text),
                    _p(f"{alert['review_status']}<br/>{alert.get('examiner_notes', '')}"),
                ]
            )
        alert_table = Table(alert_rows, colWidths=[1.0 * inch, 2.3 * inch, 2.8 * inch, 1.2 * inch])
        alert_table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#fee2e2")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(alert_table)
    else:
        story.append(_p("No heuristic/triage alerts triggered for this case."))
    story.append(Spacer(1, 8))

    # Observed Raw Facts
    story.append(Paragraph("4. Observed Raw Facts (Extracted Evidence Artifacts)", h2_style))
    fact_rows = [[_p("<b>Time (UTC)</b>"), _p("<b>Type</b>"), _p("<b>Source @ Offset</b>"), _p("<b>Raw Observed Snippet</b>")]]
    for fact in bundle["observed_raw_facts"][:60]:
        fact_rows.append(
            [
                _p(fact["event_time"]),
                _p(fact["artifact_type"]),
                _p(f"{fact.get('evidence_name', '')} #{fact['record_offset']}"),
                _p(fact["raw_snippet"][:260]),
            ]
        )
    fact_table = Table(fact_rows, colWidths=[1.25 * inch, 0.8 * inch, 1.55 * inch, 3.7 * inch])
    fact_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    story.append(fact_table)
    if len(bundle["observed_raw_facts"]) > 60:
        story.append(_p(f"<i>Showing first 60 of {len(bundle['observed_raw_facts'])} observed artifacts; full dataset available in JSON/CSV exports.</i>"))
    story.append(Spacer(1, 8))

    # Chain of Custody Audit Trail
    story.append(Paragraph("5. Chain-of-Custody Audit Trail", h2_style))
    aud_rows = [[_p("<b>Timestamp</b>"), _p("<b>User</b>"), _p("<b>Action</b>"), _p("<b>Details</b>")]]
    for aud in bundle["audit_trail"]:
        aud_rows.append(
            [
                _p(aud["timestamp_display"]),
                _p(aud["user"]),
                _p(aud["action"]),
                _p(aud["details"]),
            ]
        )
    aud_table = Table(aud_rows, colWidths=[1.7 * inch, 1.0 * inch, 1.3 * inch, 3.3 * inch])
    aud_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    story.append(aud_table)

    doc.build(story)
    pdf_bytes = buf.getvalue()
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{case_id}_triage_report.pdf"'},
    )
