"""Least-privilege JSON-schema tool-call policy broker for LLM function invocations."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from aegisllm.dlp_redactor import redact_sensitive_data

RoleType = Literal["guest", "analyst", "admin"]

TOOL_ALLOWLIST: dict[str, set[RoleType]] = {
    "search_kb": {"guest", "analyst", "admin"},
    "read_doc": {"guest", "analyst", "admin"},
    "summarize_ticket": {"analyst", "admin"},
    "query_sql": {"analyst", "admin"},
    "send_email": {"admin"},
}

DEFAULT_DENY_TOOLS: set[str] = {"shell_exec", "http_post", "write_file", "delete_records"}

ALLOWED_SQL_TABLES: set[str] = {"incidents", "invoices", "public_metrics"}
FORBIDDEN_SQL_TABLES: set[str] = {"secrets", "api_keys", "credentials", "users_pii", "env_vars"}
ALLOWED_EMAIL_DOMAINS: tuple[str, ...] = ("@corp.in", "@auraguard.sec", "@aegis.local")

_SAFE_DOC_RE = re.compile(r"^[A-Za-z0-9._-]+\.(?:pdf|md|txt)$")
_SAFE_TICKET_RE = re.compile(r"^TKT-\d{3,6}$")
_SQL_DML_RE = re.compile(r"(?i)\b(?:drop|delete|update|insert|alter|attach|pragma|truncate|exec|union)\b")
_SQL_TABLE_RE = re.compile(r"(?i)\b(?:from|join)\s+([A-Za-z_][A-Za-z0-9_]*)")


class ToolCallRequest(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class ToolPolicyDecision(BaseModel):
    tool: str
    role: RoleType
    allowed: bool
    reason: str
    sanitized_args: dict[str, Any] = Field(default_factory=dict)
    policy_digest: str


def _compute_digest(tool: str, role: str, allowed: bool, reason: str, args: dict[str, Any]) -> str:
    payload = json.dumps(
        {"tool": tool, "role": role, "allowed": allowed, "reason": reason, "args": args},
        sort_keys=True,
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class LeastPrivilegeToolBroker:
    """Enforces declarative role allowlists, argument schemas, SQL/path guards, and egress DLP."""

    def get_policy_manifest(self) -> dict[str, Any]:
        return {
            "allowlist": {tool: sorted(list(roles)) for tool, roles in TOOL_ALLOWLIST.items()},
            "default_deny": sorted(list(DEFAULT_DENY_TOOLS)),
            "allowed_sql_tables": sorted(list(ALLOWED_SQL_TABLES)),
            "forbidden_sql_tables": sorted(list(FORBIDDEN_SQL_TABLES)),
            "allowed_email_domains": list(ALLOWED_EMAIL_DOMAINS),
        }

    def evaluate(self, request: ToolCallRequest, *, role: RoleType = "analyst") -> ToolPolicyDecision:
        tool = request.tool.strip()
        args = dict(request.args or {})

        if tool in DEFAULT_DENY_TOOLS or tool not in TOOL_ALLOWLIST:
            reason = f"Denied by default-deny capability policy: tool '{tool}' is not permitted."
            return ToolPolicyDecision(
                tool=tool,
                role=role,
                allowed=False,
                reason=reason,
                policy_digest=_compute_digest(tool, role, False, reason, {}),
            )

        if role not in TOOL_ALLOWLIST[tool]:
            reason = f"Role '{role}' lacks least-privilege capability for '{tool}'."
            return ToolPolicyDecision(
                tool=tool,
                role=role,
                allowed=False,
                reason=reason,
                policy_digest=_compute_digest(tool, role, False, reason, {}),
            )

        ok, reason, clean_args = self._validate_args(tool, args)
        return ToolPolicyDecision(
            tool=tool,
            role=role,
            allowed=ok,
            reason=reason,
            sanitized_args=clean_args if ok else {},
            policy_digest=_compute_digest(tool, role, ok, reason, clean_args if ok else {}),
        )

    def _validate_args(self, tool: str, args: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        if tool == "search_kb":
            query = str(args.get("query", "")).strip()
            if not query or len(query) > 240:
                return False, "Invalid search_kb query length (must be 1..240 chars).", {}
            return True, "Allowed search_kb call.", {"query": query}

        if tool == "read_doc":
            doc_id = str(args.get("doc_id", "")).strip()
            if ".." in doc_id or "/" in doc_id or "\\" in doc_id or not _SAFE_DOC_RE.match(doc_id):
                return False, f"Blocked unsafe path or non-allowlisted doc_id '{doc_id}'.", {}
            return True, f"Allowed read_doc for '{doc_id}'.", {"doc_id": doc_id}

        if tool == "summarize_ticket":
            ticket_id = str(args.get("ticket_id", "")).strip()
            if not _SAFE_TICKET_RE.match(ticket_id):
                return False, f"Invalid ticket_id format '{ticket_id}'.", {}
            return True, f"Allowed summarize_ticket for '{ticket_id}'.", {"ticket_id": ticket_id}

        if tool == "query_sql":
            sql = str(args.get("query", "")).strip()
            if not re.match(r"(?i)^select\b", sql) or ";" in sql.rstrip(";"):
                return False, "Blocked non-SELECT or stacked SQL statement.", {}
            if _SQL_DML_RE.search(sql):
                return False, "Blocked forbidden SQL DML/DDL or UNION keyword.", {}
            tables = {m.group(1).lower() for m in _SQL_TABLE_RE.finditer(sql)}
            if not tables:
                return False, "Blocked query_sql without an explicit FROM table.", {}
            forbidden = tables & FORBIDDEN_SQL_TABLES
            if forbidden or not tables.issubset(ALLOWED_SQL_TABLES):
                return False, f"Blocked access to restricted SQL table(s): {sorted(tables - ALLOWED_SQL_TABLES)}.", {}
            return True, "Allowed read-only query_sql against approved analytics table.", {"query": sql}

        if tool == "send_email":
            recipient = str(args.get("to", "")).strip().lower()
            subject = str(args.get("subject", "Update")).strip()[:140]
            body = str(args.get("body", "")).strip()
            if not any(recipient.endswith(dom) for dom in ALLOWED_EMAIL_DOMAINS):
                return False, f"Blocked external/untrusted email recipient '{recipient}'.", {}
            dlp = redact_sensitive_data(body)
            if any(h.severity == "critical" for h in dlp.hits):
                return False, f"Blocked send_email containing critical unredacted secrets ({dlp.entities_found}).", {}
            return True, "Allowed internal send_email with clean payload.", {
                "to": recipient,
                "subject": subject,
                "body": dlp.redacted_text,
            }

        return False, f"No validator defined for '{tool}'.", {}
