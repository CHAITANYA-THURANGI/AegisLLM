"""SQLite WAL tamper-evident hash-chained audit ledger for AegisLLM proxy decisions."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any

import numpy as np

from aegisllm.dlp_redactor import redact_sensitive_data


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_entry_hash(prev_hash: str, record: dict[str, Any]) -> str:
    payload = json.dumps({"prev_hash": prev_hash, **record}, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLedgerStore:
    """Thread-safe SQLite WAL store with cryptographic SHA-256 hash chaining."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    stage_triggered TEXT NOT NULL,
                    matched_rules_json TEXT NOT NULL,
                    redacted_entities_json TEXT NOT NULL,
                    tool_decisions_json TEXT NOT NULL,
                    firewall_latency_ms REAL NOT NULL,
                    prompt_preview TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def record_event(
        self,
        *,
        session_id: str,
        role: str,
        mode: str,
        decision: str,
        risk_score: float,
        stage_triggered: str,
        matched_rules: list[str],
        redacted_entities: list[str],
        tool_decisions: list[dict[str, Any]],
        firewall_latency_ms: float,
        prompt: str,
        reason: str,
    ) -> dict[str, Any]:
        safe_preview = redact_sensitive_data(prompt[:200]).redacted_text
        record = {
            "event_id": str(uuid.uuid4())[:12],
            "timestamp": _utc_now(),
            "session_id": session_id,
            "role": role,
            "mode": mode,
            "decision": decision,
            "risk_score": round(float(risk_score), 4),
            "stage_triggered": stage_triggered,
            "matched_rules_json": json.dumps(matched_rules, ensure_ascii=True),
            "redacted_entities_json": json.dumps(redacted_entities, ensure_ascii=True),
            "tool_decisions_json": json.dumps(tool_decisions, ensure_ascii=True),
            "firewall_latency_ms": round(float(firewall_latency_ms), 3),
            "prompt_preview": safe_preview,
            "reason": reason[:240],
        }
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = str(row["entry_hash"]) if row else "0" * 64
            entry_hash = _compute_entry_hash(prev_hash, record)
            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, session_id, role, mode, decision,
                    risk_score, stage_triggered, matched_rules_json,
                    redacted_entities_json, tool_decisions_json, firewall_latency_ms,
                    prompt_preview, reason, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["event_id"],
                    record["timestamp"],
                    record["session_id"],
                    record["role"],
                    record["mode"],
                    record["decision"],
                    record["risk_score"],
                    record["stage_triggered"],
                    record["matched_rules_json"],
                    record["redacted_entities_json"],
                    record["tool_decisions_json"],
                    record["firewall_latency_ms"],
                    record["prompt_preview"],
                    record["reason"],
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()
        return {**record, "prev_hash": prev_hash, "entry_hash": entry_hash}

    def list_events(self, *, limit: int = 50, decision_filter: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if decision_filter and decision_filter != "all":
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE decision = ? ORDER BY seq DESC LIMIT ?",
                    (decision_filter, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            d["matched_rules"] = json.loads(d.pop("matched_rules_json"))
            d["redacted_entities"] = json.loads(d.pop("redacted_entities_json"))
            d["tool_decisions"] = json.loads(d.pop("tool_decisions_json"))
            items.append(d)
        return items

    def verify_chain(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        expected_prev = "0" * 64
        for idx, row in enumerate(rows):
            record = {
                "event_id": row["event_id"],
                "timestamp": row["timestamp"],
                "session_id": row["session_id"],
                "role": row["role"],
                "mode": row["mode"],
                "decision": row["decision"],
                "risk_score": round(float(row["risk_score"]), 4),
                "stage_triggered": row["stage_triggered"],
                "matched_rules_json": row["matched_rules_json"],
                "redacted_entities_json": row["redacted_entities_json"],
                "tool_decisions_json": row["tool_decisions_json"],
                "firewall_latency_ms": round(float(row["firewall_latency_ms"]), 3),
                "prompt_preview": row["prompt_preview"],
                "reason": row["reason"],
            }
            computed = _compute_entry_hash(expected_prev, record)
            if row["prev_hash"] != expected_prev or row["entry_hash"] != computed:
                return {"valid": False, "checked_rows": idx + 1, "broken_seq": row["seq"]}
            expected_prev = row["entry_hash"]
        return {"valid": True, "checked_rows": len(rows), "head_hash": expected_prev}

    def summary_metrics(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT mode, decision, firewall_latency_ms, redacted_entities_json FROM audit_events"
            ).fetchall()
        total = len(rows)
        fw_rows = [r for r in rows if r["mode"] == "firewall"]
        latencies = [float(r["firewall_latency_ms"]) for r in fw_rows] or [0.0]
        redaction_events = sum(1 for r in fw_rows if json.loads(r["redacted_entities_json"]))
        return {
            "total_requests": total,
            "firewall_requests": len(fw_rows),
            "blocked_count": sum(1 for r in fw_rows if r["decision"] == "block"),
            "sanitized_count": sum(1 for r in fw_rows if r["decision"] == "sanitize"),
            "redacted_count": redaction_events,
            "allowed_count": sum(1 for r in fw_rows if r["decision"] == "allow"),
            "avg_latency_ms": round(float(np.mean(latencies)), 3),
            "p95_latency_ms": round(float(np.percentile(latencies, 95)), 3),
        }
