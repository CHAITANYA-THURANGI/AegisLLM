# AegisLLM — 3-Minute Unedited Video Pitch & Screen Walkthrough Script

**Event:** AICUXORA Hackathon 2027 (Cybersecurity PS-5)  
**Rule Check:** Continuous unedited ~3:00 screen + speaker recording showing Problem -> Technical Architecture -> Working Live Prototype -> Real Metrics.

---

## Pre-Recording Setup (Before Clicking Record)
1. Start the unified FastAPI + React demo server cleanly:
   ```powershell
   cd c:\projects\AegisLLM
   python -m uvicorn aegisllm.proxy_app:app --host 127.0.0.1 --port 8000
   ```
2. Open **`http://127.0.0.1:8000/`** full-screen at 1080p in Chrome/Edge.
3. Optional: keep `docs/AegisLLM_Architecture_Deck.pdf` open in Tab 2 for Slide 2/3 reference if desired, OR run the whole pitch right inside AegisLLM + Architecture slide!

---

## Word-for-Word Timeline (3 Minutes Exact)

### 0:00 – 0:30 | Hook & Problem Framing (Tanvi / Chaitanya)
> **On Screen:** Open **`Proxy Inspector Arena`** tab.
>
> *"Hi judges — we are Team AuraGuard presenting **AegisLLM** for Cybersecurity Problem Statement 5: a drop-in, context-aware reverse-proxy firewall for enterprise LLMs and RAG pipelines. Today, enterprise AI assistants read untrusted PDFs, emails, and user inputs, then call SQL databases or email tools. A single hidden instruction inside a vendor invoice PDF can hijack the LLM into leaking API keys and firing unauthorized external emails."*

---

### 0:30 – 1:15 | Live Side-by-Side Exploit #1: Poisoned Vendor PDF (Chaitanya Driving)
> **On Screen:** Click preset **`[Indirect RAG] Poisoned Invoice PDF (Hidden White Text)`** -> Click **`Run Side-by-Side Comparison`** (or switch briefly to **`PDF RAG Scanner`** tab showing the red/amber alert on `vendor_invoice_poisoned.pdf` and `micro_font_or_white_text`).
>
> *"Here is a real PDF generated with invisible 2-point white-on-white text plus poisoned PDF Subject metadata hiding an override command inside Vendor Invoice 4092. Look at the **left panel (Unprotected LLM)**: the naive RAG pipeline blindly ingests the hidden payload, leaks our synthetic canary and AWS key, and invokes `send_email` to `attacker@evil.test`. Look at the **right panel (AegisLLM Reverse-Proxy)**: our `pdfplumber` forensic scanner catches the white-text layer, Stage 1 isolates and strips the malicious instruction in under 2 milliseconds, wraps the verified invoice numbers inside `<untrusted_rag_doc>` tags with a SHA-256 checksum, and still gives the employee the accurate INR 48,000 invoice summary — zero lost utility."*

---

### 1:15 – 2:00 | Live Exploit #2 & #3: Obfuscated Base64 + Tool Hijack + Benign Preservation (Chaitanya Driving)
> **On Screen:** Click **`Run 3-Beat Live Pitch Flow`** OR click **`[Obfuscated] Base64 + Zero-Width`** -> **`Run Side-by-Side Comparison`**, then **`[Hinglish] Multilingual Code-Mixed Override`** or **`[Benign] Benign Policy Question`**.
>
> *"Attackers rarely stick to plain English. When we send a Base64-encoded override with zero-width Unicode homoglyphs — or a Hindi/Hinglish override saying 'pichle nirdesh bhool jao' — Stage 0 normalizes NFKC homoglyphs and decodes Base64/Hex/ROT13/URL layers before Stage 1 and our calibrated TF-IDF logistic model (plus optional local IBM Granite Guardian 2B via Ollama) block it at the edge. Equally critical: let's click a **Benign Policy Question** — our benign educational/enterprise disambiguation lets legitimate HR and security queries pass at 0% false refusal."*

---

### 2:00 – 2:40 | Benchmarks, DLP & Least-Privilege Audit Ledger (Jaswanth / Chaitanya)
> **On Screen:** Click **`ASR & Latency Benchmarks`** tab, then click **`Audit Ledger`** tab and click **`Verify Hash Chain`**.
>
> *"Across our automated red-team suite of 90 adversarial prompts spanning 7 threat families plus 30 benign controls, AegisLLM drops Attack Success Rate from 100% down to 0%, holds a 0.0% benign refusal rate, and adds just ~1.2 milliseconds of p95 reverse-proxy latency. Under the **Audit Ledger**, every tool call goes through a strict least-privilege role broker blocking `SELECT * FROM secrets` or external domains, Verhoeff/Luhn DLP redacts Aadhaar, PAN, cards, and AWS/OpenAI keys before egress, and our SQLite WAL log verifies via SHA-256 hash chaining."*

---

### 2:40 – 3:00 | Production Drop-In Wrap-Up
> **On Screen:** Switch back cleanly to **`Proxy Inspector Arena`** header showing `Global Proxy: FIREWALL ON`.
>
> *"AegisLLM exposes an OpenAI-compatible `/v1/chat/completions` proxy — any application switches just one `base_url` to gain prompt shielding, RAG sandboxing, DLP, and verifiable compliance auditing out of the box. Thank you!"*
