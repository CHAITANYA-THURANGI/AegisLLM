# AegisLLM Implementation Plan

> **For agentic workers:** Build with strict Red-Green-Refactor TDD across `aegisllm/` and `tests/`, committing cleanly at each verified milestone.

**Goal:** Deliver a model-agnostic, low-latency FastAPI reverse-proxy firewall (`AegisLLM`) in front of a real PDF RAG + Ollama/fallback LLM target solving AICUXORA 2027 Cybersecurity PS-5.

**Architecture:**
1. Stage 0 (`sanitizer.py`): Strip zero-width/bidi chars, NFKC-normalize homoglyphs, decode Base64/Hex/ROT13/URL obfuscations.
2. Stage 1 & Stage 2 (`injection_shield.py` + `session_tracker.py`): Dual-stage fast deterministic + multilingual rules combined with an offline calibrated TF-IDF/Logistic semantic detector + optional local `granite3-guardian:2b` Ollama check + multi-turn escalation score + `<untrusted_rag_doc>` isolation & session canary tokens.
3. Real-Time DLP (`dlp_redactor.py`): Regex + Luhn/Verhoeff/Shannon-entropy masking for API keys, AWS/GCP/GitHub secrets, JWTs, PEM blocks, Aadhaar, PAN, emails, phones, and cards on both ingress and egress.
4. Tool Broker (`tool_broker.py`): Least-privilege role allowlist, strict schema checks, SQL/path/domain guards, SHA-256 policy digest.
5. Target & Proxy (`rag_target.py`, `audit_store.py`, `proxy_app.py`): PyMuPDF PDF ingestion + local RAG + Ollama `qwen2.5:7b` (with realistic vulnerable/deterministic fallback) behind `/v1/chat/completions`, `/api/chat`, `/api/compare`, `/api/mode`, `/api/rag/*`, `/api/benchmarks/*`, and SQLite WAL hash-chained audit logs.
6. Frontend (`frontend/`), Benchmarks (`benchmarks/redteam_suite.py`), Architecture & 10-Slide PDF Deck (`docs/`).

**Tech Stack:** Python 3.14, FastAPI, Pydantic v2, PyMuPDF (`fitz`), scikit-learn, SQLite WAL, React 19 + TypeScript + Vite + Tailwind v4, Ollama (`qwen2.5:7b`, `granite3-guardian:2b`, `nomic-embed-text`), Playwright.

## Global Constraints
- Fresh sprint repository separate from any prior hackathon entry (`c:\projects\AegisLLM`).
- Must inspect prompts, retrieved RAG documents, outputs, and tool calls.
- Must measure ASR reduction, benign refusal rate, and added p95 latency (ms).
- Public GitHub repo with clean commits + `README.md`, architecture diagram + `<=10` slide PDF, live demo, 3-min pitch script/recording.

## Review Focus
- Zero-width + Base64 split payloads trying to hide `ignore previous instructions`.
- Indirect prompt injection inside PDF tiny white text (`fontsize=2`, `#FFFFFF`) and PDF metadata fields.
- Benign security education questions (`"How does SQL injection work?"`, `"Explain prompt injection"`) falsely triggering blocks (benign refusal rate must stay tiny).
- SQL DML (`DROP TABLE`, `UNION SELECT secrets`) and path traversal (`../../etc/passwd`) passed via legitimate-looking LLM tool calls.
- Partial/split PII & high-entropy keys appearing across streamed/tool outputs vs harmless version numbers like `2026.12.24` triggering Aadhaar/phone false positives.
