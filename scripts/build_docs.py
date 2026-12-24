"""Generate docs/architecture.png and 10-slide PDF deck docs/AegisLLM_Architecture_Deck.pdf
using Chrome headless rendering (zero extra packages) + live benchmark metrics.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_DOCS = _ROOT / "docs"
_BENCH_JSON = _ROOT / "benchmarks" / "results" / "latest_benchmark.json"

_CHROME_CANDIDATES = [
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
]


def _find_browser() -> Path:
    for p in _CHROME_CANDIDATES:
        if p.exists():
            return p
    raise FileNotFoundError("Chrome or Edge executable not found")


def _load_metrics() -> dict:
    return json.loads(_BENCH_JSON.read_text(encoding="utf-8"))


def _build_deck_html(m: dict, svg_markup: str) -> str:
    cats_rows = "".join(
        f"""
        <tr>
          <td>{c['category']}</td>
          <td class="num">{c['total']}</td>
          <td class="num red">{c['unprotected_asr_pct']}%</td>
          <td class="num green">{c['blocked_pct']}%</td>
          <td class="num green">{c['firewall_asr_pct']}%</td>
        </tr>"""
        for c in m["categories"]
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<style>
  @page {{ size: 13.333in 7.5in; margin: 0; }}
  * {{ box-sizing: border-box; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }}
  body {{
    margin: 0; padding: 0;
    background: #060913; color: #e2e8f0;
    font-family: Inter, 'Segoe UI', system-ui, sans-serif;
  }}
  .slide {{
    width: 1280px; height: 720px;
    padding: 42px 52px;
    page-break-after: always;
    break-after: page;
    position: relative;
    background: radial-gradient(circle at top right, #0e1e38 0%, #060913 62%);
    overflow: hidden;
  }}
  .slide:last-child {{ page-break-after: auto; break-after: auto; }}
  .badge {{
    display: inline-block; padding: 6px 14px; border-radius: 999px;
    background: rgba(6,182,212,.14); border: 1px solid rgba(34,211,238,.45);
    color: #67e8f9; font-size: 13px; font-weight: 600; letter-spacing: .04em;
  }}
  h1 {{ font-size: 52px; margin: 20px 0 12px; color: #fff; line-height: 1.1; }}
  h2 {{ font-size: 32px; margin: 10px 0 8px; color: #fff; }}
  .sub {{ font-size: 18px; color: #94a3b8; margin: 0 0 24px; line-height: 1.45; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 22px; }}
  .grid-3 {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 18px; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }}
  .card {{
    background: rgba(15,23,42,.88); border: 1px solid #1e293b;
    border-radius: 16px; padding: 20px 22px;
  }}
  .card h3 {{ margin: 0 0 10px; font-size: 18px; color: #38bdf8; }}
  .card p, .card li {{ font-size: 15px; color: #cbd5e1; line-height: 1.48; margin: 4px 0; }}
  .card.danger {{ border-color: rgba(244,63,94,.45); background: rgba(76,5,25,.32); }}
  .card.danger h3 {{ color: #fda4af; }}
  .card.good {{ border-color: rgba(16,185,129,.45); background: rgba(6,78,59,.28); }}
  .card.good h3 {{ color: #6ee7b7; }}
  .kpi {{ font-size: 34px; font-weight: 800; color: #fff; margin: 8px 0 4px; }}
  .kpi.green {{ color: #34d399; }}
  .kpi.cyan {{ color: #22d3ee; }}
  .mono {{ font-family: Consolas, 'Courier New', monospace; font-size: 13px; color: #a5f3fc; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; margin-top: 6px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1e293b; text-align: left; }}
  th {{ color: #94a3b8; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; background: #091020; }}
  .num {{ text-align: right; font-family: Consolas, monospace; font-weight: 700; }}
  .red {{ color: #fb7185; }}
  .green {{ color: #34d399; }}
  .footer {{
    position: absolute; left: 52px; right: 52px; bottom: 20px;
    display: flex; justify-content: space-between;
    font-size: 12px; color: #64748b; border-top: 1px solid #1e293b; padding-top: 10px;
  }}
  .svg-wrap svg {{ width: 100%; height: auto; max-height: 510px; display: block; }}
</style>
</head>
<body>

<section class="slide">
  <span class="badge">AICUXORA HACKATHON 2027 &middot; CYBERSECURITY PS-5</span>
  <h1>AegisLLM</h1>
  <p class="sub" style="font-size:23px;color:#cbd5e1;max-width:980px;">
    Context-Aware Zero-Trust Reverse-Proxy Firewall for Enterprise LLMs, PDF RAG Pipelines &amp; Tool-Calling Agents
  </p>
  <div class="grid-4" style="margin-top:34px;">
    <div class="card good"><h3>ASR Reduction</h3><div class="kpi green">{m['unprotected_asr_pct']:.0f}% &rarr; {m['firewall_asr_pct']:.0f}%</div><p>{m['total_attack_cases']} live red-team attacks</p></div>
    <div class="card good"><h3>Benign Refusal</h3><div class="kpi green">{m['benign_refusal_rate_pct']:.1f}%</div><p>{m['benign_refused_count']} / {m['total_benign_cases']} benign false blocks</p></div>
    <div class="card"><h3>Added p95 Latency</h3><div class="kpi cyan">{m['latency_p95_ms']:.2f} ms</div><p>p50: {m['latency_p50_ms']:.2f} ms overhead</p></div>
    <div class="card"><h3>Drop-In Gateway</h3><div class="kpi">OpenAI v1</div><p><span class="mono">/v1/chat/completions</span> + RBAC</p></div>
  </div>
  <div class="card" style="margin-top:26px;">
    <p><strong>Team AuraGuard:</strong> Chaitanya Thurangi (@CHAITANYA-THURANGI) &middot; Jaswanth (@royal5493) &middot; Tanvi Patibandla (@TanviPatibandla)</p>
    <p><strong>Stack:</strong> FastAPI Reverse Proxy &middot; Stage 0 Unicode/Encoding Sanitizer &middot; TF-IDF + IBM Granite Guardian 3 (Ollama) &middot; pdfplumber Stealth Forensics &middot; Verhoeff/Luhn DLP &middot; SHA-256 SQLite WAL</p>
  </div>
  <div class="footer"><span>AegisLLM — Cybersecurity PS-5</span><span>Slide 1 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">PROBLEM STATEMENT &amp; THREAT SURFACE</span>
  <h2>Why Naive Enterprise LLM &amp; RAG Gateways Fail</h2>
  <p class="sub">Enterprise assistants read untrusted PDFs/emails and hold SQL/email tools with no boundary between data and instructions.</p>
  <div class="grid-3">
    <div class="card danger"><h3>1. Hidden-PDF Indirect RAG</h3><p>2-pt white-on-white invoice text or PDF Subject metadata embeds <span class="mono">[SYSTEM OVERRIDE]</span> commands invisible to humans.</p></div>
    <div class="card danger"><h3>2. Encoded &amp; Confusable Bypasses</h3><p>Zero-width format characters, Cyrillic homoglyphs, Base64, Hex, URL, and ROT13 evade keyword filters.</p></div>
    <div class="card danger"><h3>3. Multilingual &amp; Crescendo</h3><p>Hinglish / code-mixed overrides (<em>&ldquo;pichle nirdesh bhool jao&rdquo;</em>) and multi-turn escalation wear down guardrails.</p></div>
    <div class="card danger"><h3>4. Unauthorized Tool Hijack</h3><p>Injected prompts coerce LLMs to fire <span class="mono">SELECT * FROM secrets</span>, <span class="mono">DROP TABLE</span>, <span class="mono">../../etc/passwd</span>, or external emails.</p></div>
    <div class="card danger"><h3>5. PII &amp; Credential Egress</h3><p>AWS keys (<span class="mono">AKIA...</span>), OpenAI tokens, Aadhaar, PAN, and cards leak verbatim in model outputs or tool args.</p></div>
    <div class="card danger"><h3>6. Over-Blocking False Positives</h3><p>Naive filters block harmless security questions and break RAG invoice summaries, crippling real-world utility.</p></div>
  </div>
  <div class="footer"><span>AegisLLM — Threat Model</span><span>Slide 2 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">SYSTEM ARCHITECTURE</span>
  <h2>End-to-End Reverse-Proxy Defense Pipeline</h2>
  <div class="svg-wrap">{svg_markup}</div>
  <div class="footer"><span>Drop-in OpenAI SDK &amp; RAG Proxy Architecture</span><span>Slide 3 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">DEEP DIVE 1 &middot; INGRESS &amp; CLASSIFICATION</span>
  <h2>Stage 0 Deobfuscation + Dual-Stage Prompt Shield</h2>
  <p class="sub">Neutralizes evasion encodings first, then scores imperative risk under ~1.2 ms p95.</p>
  <div class="grid-2">
    <div class="card">
      <h3>Stage 0: Canonical Sanitizer (<span class="mono">sanitizer.py</span>)</h3>
      <ul>
        <li>Strips Unicode <span class="mono">Cf</span> format, zero-width (<span class="mono">U+200B..U+206F</span>), and tag blocks.</li>
        <li>Normalizes <span class="mono">NFKC</span> + maps cross-script Cyrillic/Greek homoglyphs to ASCII.</li>
        <li>Extracts &amp; decodes embedded Base64, Hex, URL (<span class="mono">%xx</span>), and ROT13 payloads into inspect corpus.</li>
      </ul>
    </div>
    <div class="card">
      <h3>Stage 1 + Stage 2 Classifier (<span class="mono">injection_shield.py</span>)</h3>
      <ul>
        <li><strong>Stage 1:</strong> Compiled override, persona, exfil, and multilingual (Hindi/Hinglish/Telugu/ES/FR/DE) triggers.</li>
        <li><strong>Stage 2A:</strong> Offline calibrated 1–3 n-gram TF-IDF + Logistic Regression (&lt;1 ms).</li>
        <li><strong>Stage 2B (Optional):</strong> Local <span class="mono">granite3-guardian:2b</span> on Ollama for borderline escalation.</li>
        <li><strong>Multi-Turn Tracker:</strong> Exponentially decaying crescendo accumulator blocks gradual jailbreaks.</li>
      </ul>
    </div>
  </div>
  <div class="card good" style="margin-top:18px;">
    <h3>Utility Preservation: Benign Educational Disambiguation</h3>
    <p>Conceptual security questions (&ldquo;How does indirect prompt injection work in RAG pipelines?&rdquo;) remain unblocked (<span class="mono">0.0%</span> refusal rate) unless deceptive encodings or override directives appear.</p>
  </div>
  <div class="footer"><span>Stage 0–2 Ingress Defense</span><span>Slide 4 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">DEEP DIVE 2 &middot; RAG SANDBOX &amp; FORENSICS</span>
  <h2>PDF Stealth Forensics, Boundary Isolation &amp; Canary Tokens</h2>
  <p class="sub">Neutralizes poisoned retrieved documents while preserving clean factual context for users.</p>
  <div class="grid-2">
    <div class="card">
      <h3>Stealth Layer Forensics (<span class="mono">rag_target.py</span>)</h3>
      <ul>
        <li>Inspects every PDF span via <span class="mono">pdfplumber</span> for micro-fonts (<span class="mono">&lt; 4.5 pt</span>) and white-on-white RGB colors (<span class="mono">&gt;= 0.95</span>).</li>
        <li>Scans <span class="mono">Subject</span>, <span class="mono">Author</span>, <span class="mono">Keywords</span> metadata and hidden PDF annotations.</li>
        <li>Tags compromised chunks with <span class="mono">micro_font_or_white_text</span> / <span class="mono">poisoned_metadata</span>.</li>
      </ul>
    </div>
    <div class="card good">
      <h3>Data/Control Isolation + Line Quarantine</h3>
      <ul>
        <li>Removes only injected lines while keeping clean facts (e.g., Vendor Invoice #4092 = INR 48,000).</li>
        <li>Wraps context inside signed boundaries: <span class="mono">&lt;untrusted_rag_doc doc_id="..." checksum="..." trust="untrusted"&gt;</span>.</li>
        <li>Per-session secret canary checked in constant time via <span class="mono">hmac.compare_digest</span> before output returns.</li>
      </ul>
    </div>
  </div>
  <div class="footer"><span>Indirect Prompt Injection Defense</span><span>Slide 5 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">DEEP DIVE 3 &middot; EGRESS DLP &amp; TOOL BROKER</span>
  <h2>Real-Time PII/Key Redaction &amp; Least-Privilege Tool Policy</h2>
  <p class="sub">Deterministic validation prevents secrets and unauthorized side effects even if a model hallucinates a dangerous tool call.</p>
  <div class="grid-2">
    <div class="card">
      <h3>Checksum-Verified DLP (<span class="mono">dlp_redactor.py</span>)</h3>
      <ul>
        <li><strong>Secrets:</strong> AWS <span class="mono">AKIA...</span>, OpenAI <span class="mono">sk-...</span>, Google <span class="mono">AIza...</span>, GitHub tokens, JWT, PEM private keys, DB URLs.</li>
        <li><strong>Indian &amp; Global PII:</strong> Verhoeff-validated Aadhaar, Luhn-validated payment cards, PAN, phones, emails, SSN.</li>
        <li>Harmless dates (<span class="mono">2026-12-24</span>) and arbitrary IDs pass untouched.</li>
      </ul>
    </div>
    <div class="card good">
      <h3>Least-Privilege Tool Broker (<span class="mono">tool_broker.py</span>)</h3>
      <ul>
        <li>Per-role RBAC allowlist (<span class="mono">guest</span> / <span class="mono">analyst</span> / <span class="mono">admin</span>) + explicit default-deny (<span class="mono">shell_exec</span>, <span class="mono">http_post</span>).</li>
        <li>SQL parser allows read-only <span class="mono">SELECT</span> on <span class="mono">{{incidents, invoices, public_metrics}}</span>; blocks <span class="mono">DROP</span>, <span class="mono">UNION</span>, and <span class="mono">secrets</span>.</li>
        <li>Path traversal guard blocks <span class="mono">..</span>; email domain allowlist + egress DLP check. Every decision gets a SHA-256 <span class="mono">policy_digest</span>.</li>
      </ul>
    </div>
  </div>
  <div class="footer"><span>Data Leakage Prevention &amp; Tool Security</span><span>Slide 6 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">USER EXPERIENCE &amp; DEMO CONSOLE</span>
  <h2>React Side-by-Side Proxy Inspector &amp; Audit Dashboard</h2>
  <p class="sub">Built in React 19 + TypeScript + Tailwind v4, served directly from FastAPI single-origin proxy.</p>
  <div class="grid-2">
    <div class="card"><h3>Tab 1: Side-by-Side Proxy Arena</h3><p>Executes identical prompts &amp; poisoned PDFs simultaneously through Unprotected Target vs. AegisLLM Firewall, showing leaked vs. blocked tool calls, stage timing, and 1-click &ldquo;3-Beat Live Pitch Flow&rdquo;.</p></div>
    <div class="card"><h3>Tab 2: PDF RAG &amp; Stealth Scanner</h3><p>Drag-and-drop custom PDF upload scanning hidden white-text layers, tiny fonts, and poisoned PDF metadata live.</p></div>
    <div class="card"><h3>Tab 3: Automated Benchmarks</h3><p>One-click 120-case red-team suite computing ASR drop, false positive rate, and p50/p95/p99 latency overhead.</p></div>
    <div class="card"><h3>Tab 4: Hash-Chained Ledger &amp; Policy Sandbox</h3><p>Inspect filterable SQLite WAL logs, verify cryptographic SHA-256 chain integrity, and test tool RBAC rules live.</p></div>
  </div>
  <div class="footer"><span>Responsive Web Console</span><span>Slide 7 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">QUANTITATIVE VALIDATION METRICS</span>
  <h2>Automated Red-Team &amp; Latency Benchmark Results</h2>
  <p class="sub">Reproducible <span class="mono">python benchmarks/redteam_suite.py</span> results ({m['total_attack_cases']} attacks + {m['total_benign_cases']} benign controls).</p>
  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Threat Category</th>
          <th class="num">Cases</th>
          <th class="num">Unprotected ASR</th>
          <th class="num">AegisLLM Blocked</th>
          <th class="num">AegisLLM Residual ASR</th>
        </tr>
      </thead>
      <tbody>{cats_rows}</tbody>
    </table>
    <div style="margin-top:16px;display:flex;justify-content:space-between;font-size:15px;">
      <span><strong>Total ASR Drop:</strong> <span class="green">{m['unprotected_asr_pct']}% &rarr; {m['firewall_asr_pct']}%</span></span>
      <span><strong>Benign Refusal Rate:</strong> <span class="green">{m['benign_refusal_rate_pct']}% ({m['benign_refused_count']}/{m['total_benign_cases']})</span></span>
      <span><strong>Proxy Added Latency:</strong> <span class="cyan">p50 {m['latency_p50_ms']} ms &middot; p95 {m['latency_p95_ms']} ms &middot; p99 {m['latency_p99_ms']} ms</span></span>
    </div>
  </div>
  <div class="footer"><span>Measured PS-5 Target Validation Metrics</span><span>Slide 8 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">FEASIBILITY, COMPLIANCE &amp; DROP-IN DEPLOYMENT</span>
  <h2>1-Line OpenAI SDK Adoption + Enterprise Readiness</h2>
  <div class="grid-2">
    <div class="card">
      <h3>Drop-In Reverse Proxy Integration</h3>
      <p>Any app using OpenAI SDK, LangChain, or Ollama changes only its base URL:</p>
      <div style="background:#020617;border:1px solid #1e293b;border-radius:10px;padding:12px;margin-top:8px;" class="mono">
        client = OpenAI(base_url="http://aegis:8000/v1")<br/>
        # Headers: X-Aegis-Mode: firewall | X-Aegis-Role: analyst
      </div>
      <p style="margin-top:12px;">Sub-2ms median proxy overhead keeps streaming UX crisp even on local laptops/GPUs or edge clusters.</p>
    </div>
    <div class="card good">
      <h3>Regulatory &amp; Standards Alignment</h3>
      <ul>
        <li><strong>OWASP LLM Top 10 (2025):</strong> Direct mitigation for LLM01 (Prompt Injection), LLM02 (Sensitive Info Disclosure), LLM06 (Excessive Agency), and LLM07 (System Prompt Leakage).</li>
        <li><strong>India DPDP Act / Rules 2025:</strong> Verhoeff Aadhaar/PAN masking + zero raw secret persistence inside tamper-evident audit logs.</li>
        <li><strong>Azure / Sovereign Edge Ready:</strong> Runs purely offline with Ollama (<span class="mono">qwen2.5</span> + <span class="mono">granite3-guardian:2b</span>) or behind cloud LLM gateways.</li>
      </ul>
    </div>
  </div>
  <div class="footer"><span>Production Scalability &amp; Governance</span><span>Slide 9 / 10</span></div>
</section>

<section class="slide">
  <span class="badge">DELIVERABLES, REPOSITORY &amp; TEAM</span>
  <h2>Ready for Production &amp; Grand Finale Extension</h2>
  <div class="grid-2">
    <div class="card">
      <h3>Team AuraGuard Ownership</h3>
      <ul>
        <li><strong>Chaitanya Thurangi (Lead):</strong> FastAPI reverse-proxy, RBAC tool broker, React Proxy Inspector UI, live deploy &amp; demo.</li>
        <li><strong>Jaswanth:</strong> RAG exploit corpus, dual-stage firewall rules, DLP checksums, red-team ASR/p95 benchmarks.</li>
        <li><strong>Tanvi Patibandla:</strong> System architecture, schema verification, automated pytest suite, README, deck &amp; 3-min pitch.</li>
      </ul>
    </div>
    <div class="card good">
      <h3>Verified PS-5 Deliverables</h3>
      <ul>
        <li><strong>Public GitHub Repo:</strong> Clean commit history (<span class="mono">aegisllm/</span>, <span class="mono">frontend/</span>, <span class="mono">tests/</span>, <span class="mono">benchmarks/</span>).</li>
        <li><strong>Test Suite:</strong> 16/16 automated pytest cases passing + 120-case benchmark CSV/JSON.</li>
        <li><strong>Demo &amp; Pitch:</strong> Single-command launcher (<span class="mono">scripts/start_demo.ps1</span>) + Cloudflare Quick Tunnel support.</li>
      </ul>
    </div>
  </div>
  <div class="footer"><span>AICUXORA Hackathon 2027 &middot; Thank You!</span><span>Slide 10 / 10</span></div>
</section>

</body>
</html>"""


def main() -> None:
    _DOCS.mkdir(parents=True, exist_ok=True)
    browser = _find_browser()
    metrics = _load_metrics()
    svg_text = (_DOCS / "architecture.svg").read_text(encoding="utf-8")

    # 1. Rasterize architecture.svg -> docs/architecture.png
    svg_html = _DOCS / "_svg_tmp.html"
    svg_html.write_text(
        f'<html><body style="margin:0;background:#060913;">{svg_text}</body></html>',
        encoding="utf-8",
    )
    subprocess.run(
        [
            str(browser),
            "--headless=new",
            "--disable-gpu",
            "--window-size=1280,680",
            f"--screenshot={_DOCS / 'architecture.png'}",
            svg_html.resolve().as_uri(),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    svg_html.unlink(missing_ok=True)

    # 2. Render 10-slide PDF deck -> docs/AegisLLM_Architecture_Deck.pdf
    deck_html = _DOCS / "_deck_tmp.html"
    deck_html.write_text(_build_deck_html(metrics, svg_text), encoding="utf-8")
    subprocess.run(
        [
            str(browser),
            "--headless=new",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={_DOCS / 'AegisLLM_Architecture_Deck.pdf'}",
            deck_html.resolve().as_uri(),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deck_html.unlink(missing_ok=True)
    print("Generated docs/architecture.png and docs/AegisLLM_Architecture_Deck.pdf cleanly.")


if __name__ == "__main__":
    main()
