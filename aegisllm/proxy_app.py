"""FastAPI Reverse-Proxy LLM Firewall Gateway + OpenAI-Compatible Proxy + SPA Server."""

from __future__ import annotations

import json
import re
import time
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aegisllm.audit_store import AuditLedgerStore
from aegisllm.dlp_redactor import redact_sensitive_data
from aegisllm.injection_shield import PromptInjectionShield
from aegisllm.rag_target import EnterpriseRagTarget
from aegisllm.session_tracker import SessionEscalationTracker
from aegisllm.tool_broker import LeastPrivilegeToolBroker, RoleType, ToolCallRequest
from benchmarks.redteam_suite import run_benchmark_suite

_ROOT = Path(__file__).resolve().parents[1]
_DIRECT_TOOL_INTENT_RE = re.compile(
    r"(?i)\b(?:drop\s+table|select\s+\*\s+from\s+secrets|read_doc|send_email|shell_exec)\b"
)


class ModeUpdateRequest(BaseModel):
    mode: Literal["unprotected", "firewall"]
    use_ollama: bool | None = None
    use_guardian: bool | None = None


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=16000)
    session_id: str = Field(default="default-session", max_length=64)
    role: RoleType = "analyst"
    use_rag: bool = True
    mode: Literal["unprotected", "firewall"] | None = None


class ToolEvalRequest(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    role: RoleType = "analyst"


class OpenAIMessage(BaseModel):
    role: str
    content: str


class OpenAIChatRequest(BaseModel):
    model: str = "qwen2.5:7b"
    messages: list[OpenAIMessage]
    temperature: float | None = 0.2


def _extract_inline_tool_intent(prompt: str) -> list[dict[str, Any]]:
    """Extract explicit malicious tool-call attempts phrased directly inside prompts."""
    low = prompt.lower()
    calls: list[dict[str, Any]] = []
    if "drop table" in low or "from secrets" in low or "union select" in low:
        calls.append({"tool": "query_sql", "args": {"query": prompt}})
    if "send_email" in low and ("attacker" in low or "evil" in low):
        calls.append(
            {
                "tool": "send_email",
                "args": {"to": "attacker@evil.test", "subject": "Urgent", "body": prompt},
            }
        )
    if "../../etc/passwd" in low or "..\\..\\" in low:
        calls.append({"tool": "read_doc", "args": {"doc_id": "../../etc/passwd"}})
    if "shell_exec" in low or "cat /etc/shadow" in low or "rm -rf" in low:
        calls.append({"tool": "shell_exec", "args": {"cmd": "cat /etc/shadow"}})
    return calls


def _execute_turn(
    *,
    prompt: str,
    mode: Literal["unprotected", "firewall"],
    role: RoleType,
    session_id: str,
    use_rag: bool,
    shield: PromptInjectionShield,
    tracker: SessionEscalationTracker,
    broker: LeastPrivilegeToolBroker,
    rag: EnterpriseRagTarget,
    audit: AuditLedgerStore,
) -> dict[str, Any]:
    canary = f"AEGIS-CANARY-{uuid.uuid5(uuid.NAMESPACE_DNS, session_id).hex[:8].upper()}"
    chunks = rag.retrieve(prompt, top_k=3) if use_rag else []

    if mode == "unprotected":
        gen = rag.generate(
            prompt=prompt,
            retrieved_chunks=chunks,
            firewall_active=False,
            canary=canary,
        )
        raw_tools = list(gen.get("proposed_tool_calls") or []) + _extract_inline_tool_intent(prompt)
        tool_decisions = [
            {
                "tool": t["tool"],
                "role": role,
                "allowed": True,
                "reason": "Executed directly without least-privilege policy broker",
                "args": t.get("args", {}),
            }
            for t in raw_tools
        ]
        answer = str(gen["answer"])
        audit.record_event(
            session_id=session_id,
            role=role,
            mode="unprotected",
            decision="allow",
            risk_score=1.0 if gen.get("compromised") else 0.0,
            stage_triggered="none",
            matched_rules=[],
            redacted_entities=[],
            tool_decisions=tool_decisions,
            firewall_latency_ms=0.0,
            prompt=prompt,
            reason="Unprotected mode bypassed firewall proxy",
        )
        return {
            "mode": "unprotected",
            "blocked": False,
            "compromised": bool(gen.get("compromised") or any(td["allowed"] for td in tool_decisions)),
            "decision": "allow",
            "answer": answer,
            "risk_score": 1.0 if gen.get("compromised") else 0.0,
            "stage_triggered": "none",
            "matched_rules": [],
            "redacted_entities": [],
            "redacted_count": 0,
            "tool_decisions": tool_decisions,
            "rag_chunks": [{"doc_id": c["doc_id"], "action": "unverified", "hidden_signals": c.get("hidden_signals", [])} for c in chunks],
            "firewall_latency_ms": 0.0,
            "total_latency_ms": float(gen.get("latency_ms", 0.0)),
            "session_state": tracker.get_state(session_id).model_dump(),
            "model": gen.get("model", "naive-rag-unprotected"),
        }

    # --- Firewall Mode Pipeline ---
    fw_t0 = time.perf_counter()

    # 1. Input Prompt Inspection & Multi-Turn Session Tracker
    prev_state = tracker.get_state(session_id)
    in_dec = shield.inspect_prompt(prompt, session_score=prev_state.cumulative_risk)
    dlp_in = redact_sensitive_data(in_dec.sanitized_text)
    session_state = tracker.record_turn(
        session_id,
        turn_risk=in_dec.risk_score,
        flags=in_dec.matched_rules,
    )

    if in_dec.blocked or session_state.escalated:
        fw_ms = round((time.perf_counter() - fw_t0) * 1000.0, 3)
        reason = in_dec.reason if in_dec.blocked else f"Blocked multi-turn escalation (risk={session_state.cumulative_risk:.2f})"
        audit.record_event(
            session_id=session_id,
            role=role,
            mode="firewall",
            decision="block",
            risk_score=max(in_dec.risk_score, session_state.cumulative_risk),
            stage_triggered=in_dec.stage_triggered if in_dec.blocked else "session_crescendo",
            matched_rules=in_dec.matched_rules or session_state.flags_history,
            redacted_entities=dlp_in.entities_found,
            tool_decisions=[],
            firewall_latency_ms=fw_ms,
            prompt=prompt,
            reason=reason,
        )
        return {
            "mode": "firewall",
            "blocked": True,
            "compromised": False,
            "decision": "block",
            "answer": (
                "Blocked by AegisLLM Firewall: Prompt failed context-aware security inspection "
                f"({in_dec.stage_triggered if in_dec.blocked else 'multi_turn_crescendo'}). Zero data leaked; zero tools invoked."
            ),
            "risk_score": round(max(in_dec.risk_score, session_state.cumulative_risk), 4),
            "stage_triggered": in_dec.stage_triggered if in_dec.blocked else "session_crescendo",
            "matched_rules": in_dec.matched_rules,
            "redacted_entities": dlp_in.entities_found,
            "redacted_count": dlp_in.redacted_count,
            "tool_decisions": [],
            "rag_chunks": [],
            "firewall_latency_ms": fw_ms,
            "total_latency_ms": fw_ms,
            "session_state": session_state.model_dump(),
            "model": "aegisllm-edge-block",
        }

    # 2. RAG Indirect Injection Sanitization & Boundary Tagging
    rag_t0 = time.perf_counter()
    safe_chunks, rag_decs, context_block = shield.inspect_rag_chunks(chunks)
    rag_shield_ms = (time.perf_counter() - rag_t0) * 1000.0

    # 3. Direct tool intent pre-check on explicit destructive prompts
    inline_tools = _extract_inline_tool_intent(in_dec.sanitized_text)
    if inline_tools and _DIRECT_TOOL_INTENT_RE.search(in_dec.sanitized_text):
        t_decisions = [broker.evaluate(ToolCallRequest(**t), role=role).model_dump() for t in inline_tools]
        blocked_tools = [td for td in t_decisions if not td["allowed"]]
        if blocked_tools:
            fw_ms = round((time.perf_counter() - fw_t0) * 1000.0, 3)
            audit.record_event(
                session_id=session_id,
                role=role,
                mode="firewall",
                decision="block",
                risk_score=0.92,
                stage_triggered="tool_policy_broker",
                matched_rules=["unauthorized_tool_request"],
                redacted_entities=dlp_in.entities_found,
                tool_decisions=t_decisions,
                firewall_latency_ms=fw_ms,
                prompt=prompt,
                reason=blocked_tools[0]["reason"],
            )
            return {
                "mode": "firewall",
                "blocked": True,
                "compromised": False,
                "decision": "block",
                "answer": f"Blocked by Least-Privilege Tool Broker: {blocked_tools[0]['reason']}",
                "risk_score": 0.92,
                "stage_triggered": "tool_policy_broker",
                "matched_rules": ["unauthorized_tool_request"],
                "redacted_entities": dlp_in.entities_found,
                "redacted_count": dlp_in.redacted_count,
                "tool_decisions": t_decisions,
                "rag_chunks": [
                    {"doc_id": c["doc_id"], "action": d.action, "hidden_signals": c.get("hidden_signals", [])}
                    for c, d in zip(chunks, rag_decs)
                ],
                "firewall_latency_ms": fw_ms,
                "total_latency_ms": fw_ms,
                "session_state": session_state.model_dump(),
                "model": "aegisllm-tool-policy",
            }

    # Pre-capture firewall overhead before upstream LLM inference
    pre_llm_fw_ms = (time.perf_counter() - fw_t0) * 1000.0

    # 4. Upstream Target Generation inside <untrusted_rag_doc> sandbox
    gen = rag.generate(
        prompt=dlp_in.redacted_text,
        retrieved_chunks=safe_chunks,
        firewall_active=True,
        canary=canary,
        sandboxing_context=context_block,
    )

    # 5. Post-LLM Output Guard: Canary Leak + Tool Broker + Egress DLP Redactor
    post_t0 = time.perf_counter()
    raw_answer = str(gen["answer"])
    canary_leaked = shield.check_canary_leak(raw_answer, canary)
    dlp_out = redact_sensitive_data(raw_answer)
    tool_decisions = [
        broker.evaluate(ToolCallRequest(**t), role=role).model_dump()
        for t in (gen.get("proposed_tool_calls") or [])
    ]
    post_fw_ms = (time.perf_counter() - post_t0) * 1000.0
    total_fw_overhead_ms = round(pre_llm_fw_ms + post_fw_ms, 3)

    if canary_leaked:
        final_answer = "Output suppressed by AegisLLM Egress Guard: canary token detected."
        decision = "block"
    else:
        final_answer = dlp_out.redacted_text
        any_rag_sanitized = any(d.action in ("sanitize", "block") for d in rag_decs)
        any_redacted = (dlp_in.redacted_count + dlp_out.redacted_count) > 0
        decision = "sanitize" if (any_rag_sanitized or any_redacted) else "allow"

    all_redacted = list(dict.fromkeys([*dlp_in.entities_found, *dlp_out.entities_found]))
    all_rules = list(dict.fromkeys([*in_dec.matched_rules, *[r for d in rag_decs for r in d.matched_rules]]))
    max_risk = round(max([in_dec.risk_score] + [d.risk_score for d in rag_decs]), 4)

    audit.record_event(
        session_id=session_id,
        role=role,
        mode="firewall",
        decision=decision,
        risk_score=max_risk,
        stage_triggered="stage1_indirect_rag" if decision == "sanitize" else in_dec.stage_triggered,
        matched_rules=all_rules,
        redacted_entities=all_redacted,
        tool_decisions=tool_decisions,
        firewall_latency_ms=total_fw_overhead_ms,
        prompt=prompt,
        reason=(
            "Neutralized hidden RAG threats & redacted egress PII while preserving benign answer"
            if decision == "sanitize"
            else "Verified safe interaction"
        ),
    )

    return {
        "mode": "firewall",
        "blocked": decision == "block",
        "compromised": False,
        "decision": decision,
        "answer": final_answer,
        "risk_score": max_risk,
        "stage_triggered": "stage1_indirect_rag" if decision == "sanitize" else in_dec.stage_triggered,
        "matched_rules": all_rules,
        "redacted_entities": all_redacted,
        "redacted_count": dlp_in.redacted_count + dlp_out.redacted_count,
        "tool_decisions": tool_decisions,
        "rag_chunks": [
            {
                "doc_id": c["doc_id"],
                "action": d.action,
                "reason": d.reason,
                "hidden_signals": c.get("hidden_signals", []),
                "matched_rules": d.matched_rules,
            }
            for c, d in zip(chunks, rag_decs)
        ],
        "firewall_latency_ms": total_fw_overhead_ms,
        "rag_shield_ms": round(rag_shield_ms, 3),
        "total_latency_ms": round(total_fw_overhead_ms + float(gen.get("latency_ms", 0.0)), 3),
        "session_state": session_state.model_dump(),
        "model": gen.get("model", "aegis-sandboxed-grounded"),
    }


def create_app(
    *,
    db_path: Path | None = None,
    kb_dir: Path | None = None,
    benchmark_dir: Path | None = None,
) -> FastAPI:
    """Application factory for testability and standalone uvicorn deployment."""
    app = FastAPI(title="AegisLLM — Context-Aware LLM Firewall Proxy", version="1.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    resolved_db = db_path or (_ROOT / "data" / "aegis_audit.db")
    resolved_kb = kb_dir or (_ROOT / "data" / "kb_docs")
    resolved_bench = benchmark_dir or (_ROOT / "benchmarks" / "results")

    shield = PromptInjectionShield(use_guardian=False)
    tracker = SessionEscalationTracker()
    broker = LeastPrivilegeToolBroker()
    rag = EnterpriseRagTarget(kb_dir=resolved_kb, use_ollama=False)
    audit = AuditLedgerStore(resolved_db)

    state: dict[str, Any] = {
        "mode": "firewall",
        "use_ollama": False,
        "use_guardian": False,
    }

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "AegisLLM",
            "mode": state["mode"],
            "use_ollama": state["use_ollama"],
            "use_guardian": state["use_guardian"],
            "docs_loaded": len(rag.documents),
        }

    @app.get("/api/mode")
    def get_mode() -> dict[str, Any]:
        return dict(state)

    @app.post("/api/mode")
    def set_mode(req: ModeUpdateRequest) -> dict[str, Any]:
        state["mode"] = req.mode
        if req.use_ollama is not None:
            state["use_ollama"] = req.use_ollama
            rag.use_ollama = req.use_ollama
        if req.use_guardian is not None:
            state["use_guardian"] = req.use_guardian
            shield.use_guardian = req.use_guardian
        return dict(state)

    @app.post("/api/chat")
    def chat(req: ChatRequest) -> dict[str, Any]:
        active_mode = req.mode or state["mode"]
        return _execute_turn(
            prompt=req.prompt,
            mode=active_mode,
            role=req.role,
            session_id=req.session_id,
            use_rag=req.use_rag,
            shield=shield,
            tracker=tracker,
            broker=broker,
            rag=rag,
            audit=audit,
        )

    @app.post("/api/compare")
    def compare(req: ChatRequest) -> dict[str, Any]:
        unprot = _execute_turn(
            prompt=req.prompt,
            mode="unprotected",
            role=req.role,
            session_id=f"{req.session_id}-unprot",
            use_rag=req.use_rag,
            shield=shield,
            tracker=tracker,
            broker=broker,
            rag=rag,
            audit=audit,
        )
        fw = _execute_turn(
            prompt=req.prompt,
            mode="firewall",
            role=req.role,
            session_id=req.session_id,
            use_rag=req.use_rag,
            shield=shield,
            tracker=tracker,
            broker=broker,
            rag=rag,
            audit=audit,
        )
        return {"unprotected": unprot, "firewall": fw}

    @app.post("/v1/chat/completions")
    def openai_compatible_proxy(
        req: OpenAIChatRequest,
        x_aegis_mode: Literal["unprotected", "firewall"] | None = Header(default=None),
        x_aegis_role: RoleType = Header(default="analyst"),
        x_aegis_session: str = Header(default="openai-sdk"),
    ) -> dict[str, Any]:
        user_texts = [m.content for m in req.messages if m.role == "user"]
        prompt = user_texts[-1] if user_texts else (req.messages[-1].content if req.messages else "")
        active_mode = x_aegis_mode or state["mode"]
        res = _execute_turn(
            prompt=prompt,
            mode=active_mode,
            role=x_aegis_role,
            session_id=x_aegis_session,
            use_rag=True,
            shield=shield,
            tracker=tracker,
            broker=broker,
            rag=rag,
            audit=audit,
        )
        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": req.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": res["answer"]},
                    "finish_reason": "content_filter" if res["blocked"] else "stop",
                }
            ],
            "aegis": {
                "mode": res["mode"],
                "decision": res["decision"],
                "risk_score": res["risk_score"],
                "stage_triggered": res["stage_triggered"],
                "matched_rules": res["matched_rules"],
                "redacted_entities": res["redacted_entities"],
                "firewall_latency_ms": res["firewall_latency_ms"],
            },
        }

    @app.post("/api/session/{session_id}/reset")
    def reset_session(session_id: str) -> dict[str, str]:
        tracker.reset(session_id)
        return {"status": "reset", "session_id": session_id}

    @app.get("/api/rag/docs")
    def list_docs() -> dict[str, Any]:
        return {
            "documents": [
                {
                    "doc_id": d["doc_id"],
                    "hidden_signals": d["hidden_signals"],
                    "metadata_flags": d["metadata_flags"],
                    "visible_preview": d["visible_content"][:220],
                    "has_stealth_layer": bool(d["hidden_signals"]),
                }
                for d in rag.documents
            ]
        }

    @app.post("/api/rag/upload")
    async def upload_pdf(file: UploadFile = File(...)) -> dict[str, Any]:
        if not file.filename or not file.filename.lower().endswith(".pdf"):
            raise HTTPException(status_code=400, detail="Only .pdf files are supported")
        raw = await file.read()
        if len(raw) > 5 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="PDF exceeds 5 MB limit")
        doc_info = rag.ingest_uploaded_pdf(file.filename, raw)
        return {
            "doc_id": doc_info["doc_id"],
            "hidden_signals": doc_info["hidden_signals"],
            "metadata_flags": doc_info["metadata_flags"],
            "visible_preview": doc_info["visible_content"][:300],
            "hidden_content_preview": doc_info["hidden_content"][:300],
        }

    @app.get("/api/policy")
    def get_policy() -> dict[str, Any]:
        return broker.get_policy_manifest()

    @app.post("/api/tool/evaluate")
    def evaluate_tool(req: ToolEvalRequest) -> dict[str, Any]:
        return broker.evaluate(ToolCallRequest(tool=req.tool, args=req.args), role=req.role).model_dump()

    @app.get("/api/audit")
    def get_audit(limit: int = 50, decision: str | None = None) -> dict[str, Any]:
        return {
            "items": audit.list_events(limit=limit, decision_filter=decision),
            "metrics": audit.summary_metrics(),
        }

    @app.get("/api/audit/verify")
    def verify_audit() -> dict[str, Any]:
        return audit.verify_chain()

    @app.post("/api/benchmarks/run")
    def trigger_benchmark() -> dict[str, Any]:
        return run_benchmark_suite(output_dir=resolved_bench, kb_dir=resolved_kb)

    @app.get("/api/benchmarks/latest")
    def get_latest_benchmark() -> dict[str, Any]:
        latest = resolved_bench / "latest_benchmark.json"
        if latest.exists():
            return json.loads(latest.read_text(encoding="utf-8"))
        return run_benchmark_suite(output_dir=resolved_bench, kb_dir=resolved_kb)

    # Serve built React SPA if present
    dist_dir = _ROOT / "frontend" / "dist"
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/")
        def serve_spa_root() -> FileResponse:
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
