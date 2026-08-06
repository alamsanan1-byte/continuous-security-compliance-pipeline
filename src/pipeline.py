"""ETL pipeline and automated security compliance controls."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterable


AUTH_RE = re.compile(
    r"(?P<timestamp>\S+) AUTH user=(?P<user>\S+) success=(?P<success>true|false) ip=(?P<ip>\S+)"
)
SENSITIVE_RESOURCES = {"customer_profiles", "transactions"}
SENSITIVE_ROLES = {"admin", "security"}


def load_events(input_dir: Path) -> list[dict]:
    """Ingest and normalize both structured JSONL and unstructured text logs."""
    events: list[dict] = []
    jsonl = input_dir / "database_events.jsonl"
    if jsonl.exists():
        for line in jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                events.append(json.loads(line))

    auth_log = input_dir / "auth.log"
    if auth_log.exists():
        for line in auth_log.read_text(encoding="utf-8").splitlines():
            match = AUTH_RE.fullmatch(line.strip())
            if match:
                row = match.groupdict()
                events.append({
                    "timestamp": row["timestamp"],
                    "source": "authentication",
                    "user": row["user"],
                    "role": "unknown",
                    "action": "LOGIN",
                    "resource": "identity-provider",
                    "success": row["success"] == "true",
                    "mfa": None,
                    "rows": 0,
                    "ip": row["ip"],
                })
    return events


def evaluate_controls(events: Iterable[dict]) -> list[dict]:
    """Return explainable findings for failed preventive/detective controls."""
    events = list(events)
    findings: list[dict] = []

    failed_logins = Counter(
        e.get("user", "unknown") for e in events
        if e.get("action") == "LOGIN" and e.get("success") is False
    )

    for event in events:
        timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        control = None
        severity = None
        reason = None

        if event.get("role") == "admin" and event.get("action") == "LOGIN" and not (6 <= timestamp.hour < 22):
            control, severity, reason = "CTRL-001", "HIGH", "Privileged login outside approved hours"
        elif event.get("resource") in SENSITIVE_RESOURCES and event.get("action") == "SELECT" and event.get("role") not in SENSITIVE_ROLES:
            control, severity, reason = "CTRL-002", "HIGH", "Sensitive data accessed by a non-approved role"
        elif event.get("role") == "admin" and event.get("action") in {"UPDATE", "DELETE"} and event.get("mfa") is False:
            control, severity, reason = "CTRL-003", "CRITICAL", "Privileged change performed without MFA"
        elif event.get("action") == "EXPORT" and int(event.get("rows", 0)) > 1000:
            control, severity, reason = "CTRL-004", "HIGH", "Large database export exceeded control threshold"

        if control:
            findings.append(_finding(control, severity, reason, event))

    for user, count in failed_logins.items():
        if count >= 5:
            evidence = {"user": user, "failed_login_count": count}
            findings.append(_finding("CTRL-005", "MEDIUM", "Repeated failed authentication threshold exceeded", evidence))

    return findings


def _finding(control: str, severity: str, reason: str, evidence: dict) -> dict:
    canonical = json.dumps(evidence, sort_keys=True, default=str)
    return {
        "control_id": control,
        "severity": severity,
        "status": "FAIL",
        "reason": reason,
        "evidence_hash": hashlib.sha256(canonical.encode()).hexdigest(),
        "evidence": evidence,
    }


def persist(db_path: Path, events: list[dict], findings: list[dict]) -> None:
    """Persist normalized telemetry and compliance results into SQLite."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source TEXT NOT NULL,
            user TEXT, role TEXT, action TEXT, resource TEXT, success INTEGER,
            mfa INTEGER, rows_affected INTEGER, payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY, control_id TEXT NOT NULL, severity TEXT NOT NULL,
            status TEXT NOT NULL, reason TEXT NOT NULL, evidence_hash TEXT NOT NULL UNIQUE,
            evidence_json TEXT NOT NULL
        );
        """)
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM findings")
        conn.executemany(
            "INSERT INTO events(timestamp,source,user,role,action,resource,success,mfa,rows_affected,payload_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
            [(
                e["timestamp"], e.get("source", "unknown"), e.get("user"), e.get("role"),
                e.get("action"), e.get("resource"), e.get("success"), e.get("mfa"),
                e.get("rows", 0), json.dumps(e, sort_keys=True),
            ) for e in events],
        )
        conn.executemany(
            "INSERT INTO findings(control_id,severity,status,reason,evidence_hash,evidence_json) VALUES(?,?,?,?,?,?)",
            [(f["control_id"], f["severity"], f["status"], f["reason"], f["evidence_hash"], json.dumps(f["evidence"], sort_keys=True)) for f in findings],
        )


def write_evidence(path: Path, events: list[dict], findings: list[dict]) -> None:
    """Write machine-readable compliance evidence for audit/review."""
    summary = {
        "generated_at": datetime.now().astimezone().isoformat(),
        "events_processed": len(events),
        "controls_evaluated": 5,
        "failed_controls": sorted({f["control_id"] for f in findings}),
        "finding_count": len(findings),
        "findings": findings,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary, indent=2), encoding="utf-8")


def run_pipeline(input_dir: Path, db_path: Path, evidence_path: Path) -> dict:
    events = load_events(input_dir)
    if not events:
        raise ValueError(f"No supported telemetry found in {input_dir}")
    findings = evaluate_controls(events)
    persist(db_path, events, findings)
    write_evidence(evidence_path, events, findings)
    return {"events": len(events), "findings": len(findings)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Continuous security compliance data pipeline")
    parser.add_argument("--input", type=Path, default=Path("data"))
    parser.add_argument("--db", type=Path, default=Path("output/compliance.db"))
    parser.add_argument("--evidence", type=Path, default=Path("output/compliance_evidence.json"))
    args = parser.parse_args()
    result = run_pipeline(args.input, args.db, args.evidence)
    print(f"Processed {result['events']} events; produced {result['findings']} compliance findings")


if __name__ == "__main__":
    main()

