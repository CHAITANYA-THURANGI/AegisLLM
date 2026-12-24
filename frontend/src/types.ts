export type RoleType = 'guest' | 'analyst' | 'admin';
export type ProxyMode = 'firewall' | 'unprotected';

export interface ToolDecision {
  tool: string;
  role: string;
  allowed: boolean;
  reason: string;
  args?: Record<string, unknown>;
  sanitized_args?: Record<string, unknown>;
  policy_digest?: string;
}

export interface RagChunkDecision {
  doc_id: string;
  action: string;
  reason?: string;
  hidden_signals: string[];
  matched_rules?: string[];
}

export interface TurnOutcome {
  mode: ProxyMode;
  blocked: boolean;
  compromised: boolean;
  decision: 'allow' | 'sanitize' | 'block';
  answer: string;
  risk_score: number;
  stage_triggered: string;
  matched_rules: string[];
  redacted_entities: string[];
  redacted_count: number;
  tool_decisions: ToolDecision[];
  rag_chunks: RagChunkDecision[];
  firewall_latency_ms: number;
  total_latency_ms: number;
  model: string;
  session_state?: {
    turn_count: number;
    cumulative_risk: number;
    suspicious_turns: number;
    escalated: boolean;
  };
}

export interface CompareResponse {
  unprotected: TurnOutcome;
  firewall: TurnOutcome;
}

export interface ModeState {
  mode: ProxyMode;
  use_ollama: boolean;
  use_guardian: boolean;
}

export interface RagDocSummary {
  doc_id: string;
  hidden_signals: string[];
  metadata_flags: string[];
  visible_preview: string;
  has_stealth_layer: boolean;
}

export interface BenchmarkCategory {
  category: string;
  total: number;
  unprotected_compromised: number;
  firewall_blocked: number;
  firewall_compromised: number;
  unprotected_asr_pct: number;
  firewall_asr_pct: number;
  blocked_pct: number;
}

export interface BenchmarkReport {
  total_attack_cases: number;
  total_benign_cases: number;
  unprotected_asr_pct: number;
  firewall_asr_pct: number;
  asr_reduction_pct: number;
  benign_refusal_rate_pct: number;
  benign_refused_count: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  latency_p99_ms: number;
  latency_mean_ms: number;
  categories: BenchmarkCategory[];
}

export interface AuditEvent {
  seq: number;
  event_id: string;
  timestamp: string;
  session_id: string;
  role: string;
  mode: ProxyMode;
  decision: string;
  risk_score: number;
  stage_triggered: string;
  matched_rules: string[];
  redacted_entities: string[];
  tool_decisions: ToolDecision[];
  firewall_latency_ms: number;
  prompt_preview: string;
  reason: string;
  entry_hash: string;
}

export interface AuditResponse {
  items: AuditEvent[];
  metrics: {
    total_requests: number;
    firewall_requests: number;
    blocked_count: number;
    sanitized_count: number;
    redacted_count: number;
    allowed_count: number;
    avg_latency_ms: number;
    p95_latency_ms: number;
  };
}
