import type {
  AuditResponse,
  BenchmarkReport,
  CompareResponse,
  ModeState,
  ProxyMode,
  RagDocSummary,
  RoleType,
} from './types';

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API ${res.status}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getMode: () => jsonFetch<ModeState>('/api/mode'),
  setMode: (payload: { mode: ProxyMode; use_ollama?: boolean; use_guardian?: boolean }) =>
    jsonFetch<ModeState>('/api/mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  compare: (payload: { prompt: string; role: RoleType; session_id: string; use_rag: boolean }) =>
    jsonFetch<CompareResponse>('/api/compare', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  resetSession: (sessionId: string) =>
    jsonFetch<{ status: string }>(`/api/session/${encodeURIComponent(sessionId)}/reset`, { method: 'POST' }),
  getDocs: () => jsonFetch<{ documents: RagDocSummary[] }>('/api/rag/docs'),
  uploadPdf: async (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return jsonFetch<{
      doc_id: string;
      hidden_signals: string[];
      metadata_flags: string[];
      visible_preview: string;
      hidden_content_preview: string;
    }>('/api/rag/upload', { method: 'POST', body: fd });
  },
  getBenchmarks: () => jsonFetch<BenchmarkReport>('/api/benchmarks/latest'),
  runBenchmarks: () => jsonFetch<BenchmarkReport>('/api/benchmarks/run', { method: 'POST' }),
  getAudit: (decision = 'all') =>
    jsonFetch<AuditResponse>(`/api/audit?limit=40&decision=${encodeURIComponent(decision)}`),
  verifyChain: () =>
    jsonFetch<{ valid: boolean; checked_rows: number; head_hash?: string }>('/api/audit/verify'),
  getPolicy: () =>
    jsonFetch<{
      allowlist: Record<string, string[]>;
      default_deny: string[];
      allowed_sql_tables: string[];
      forbidden_sql_tables: string[];
      allowed_email_domains: string[];
    }>('/api/policy'),
  evaluateTool: (payload: { tool: string; args: Record<string, unknown>; role: RoleType }) =>
    jsonFetch<{ allowed: boolean; reason: string; policy_digest: string }>('/api/tool/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
};
