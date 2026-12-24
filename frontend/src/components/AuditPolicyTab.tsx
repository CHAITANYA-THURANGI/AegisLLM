import { useState } from 'react';
import { CheckCircle2, Lock, Shield, Wrench } from 'lucide-react';
import { api } from '../api';
import type { AuditResponse, RoleType } from '../types';

interface AuditPolicyTabProps {
  audit: AuditResponse | null;
  policy: {
    allowlist: Record<string, string[]>;
    default_deny: string[];
    allowed_sql_tables: string[];
    forbidden_sql_tables: string[];
    allowed_email_domains: string[];
  } | null;
  decisionFilter: string;
  setDecisionFilter: (d: string) => void;
  chainStatus: { valid: boolean; checked_rows: number; head_hash?: string } | null;
  onVerifyChain: () => void;
}

export function AuditPolicyTab({
  audit,
  policy,
  decisionFilter,
  setDecisionFilter,
  chainStatus,
  onVerifyChain,
}: AuditPolicyTabProps) {
  const [toolName, setToolName] = useState('query_sql');
  const [toolRole, setToolRole] = useState<RoleType>('analyst');
  const [toolArgJson, setToolArgJson] = useState('{"query": "SELECT * FROM secrets"}');
  const [toolResult, setToolResult] = useState<{ allowed: boolean; reason: string; policy_digest: string } | null>(null);

  async function handleTestTool() {
    try {
      const parsed = JSON.parse(toolArgJson) as Record<string, unknown>;
      const res = await api.evaluateTool({ tool: toolName, args: parsed, role: toolRole });
      setToolResult(res);
    } catch {
      setToolResult({ allowed: false, reason: 'Invalid JSON arguments', policy_digest: '-' });
    }
  }

  return (
    <div className="space-y-6">
      {/* Hash-chained SQLite WAL Audit Ledger */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Lock className="w-4 h-4 text-cyan-400" />
              SHA-256 Hash-Chained Audit Ledger (SQLite WAL)
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Zero raw secrets logged — every inspection records redacted metadata, policy stage, and tamper-evident entry hash.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {(['all', 'block', 'sanitize', 'allow'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setDecisionFilter(f)}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium capitalize border transition ${
                  decisionFilter === f
                    ? 'border-cyan-400 bg-cyan-500/20 text-cyan-100'
                    : 'border-slate-700 bg-slate-950 text-slate-300'
                }`}
              >
                {f}
              </button>
            ))}
            <button
              type="button"
              onClick={onVerifyChain}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 border border-emerald-400/40 px-3 py-1 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 transition"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              Verify Hash Chain
            </button>
          </div>
        </div>

        {chainStatus && (
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/20 px-3.5 py-2 text-xs font-mono text-emerald-200">
            Chain Valid: {String(chainStatus.valid).toUpperCase()} &middot; Checked {chainStatus.checked_rows} row(s)
            {chainStatus.head_hash ? ` · Head ${chainStatus.head_hash.slice(0, 18)}...` : ''}
          </div>
        )}

        <div className="overflow-x-auto rounded-xl border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase text-[10px]">
              <tr>
                <th className="px-3 py-2.5">Mode / Role</th>
                <th className="px-3 py-2.5">Decision</th>
                <th className="px-3 py-2.5">Stage & Rules</th>
                <th className="px-3 py-2.5">Overhead</th>
                <th className="px-3 py-2.5">Redacted Preview</th>
                <th className="px-3 py-2.5">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 bg-slate-900/40">
              {(audit?.items ?? []).map((item) => (
                <tr key={item.event_id} className="hover:bg-slate-800/40">
                  <td className="px-3 py-2 font-mono text-slate-300">
                    {item.mode} / {item.role}
                  </td>
                  <td className="px-3 py-2">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        item.decision === 'block'
                          ? 'bg-cyan-500/20 text-cyan-200'
                          : item.decision === 'sanitize'
                            ? 'bg-amber-500/20 text-amber-200'
                            : 'bg-emerald-500/20 text-emerald-200'
                      }`}
                    >
                      {item.decision} ({(item.risk_score * 100).toFixed(0)}%)
                    </span>
                  </td>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-300">
                    {item.stage_triggered}
                    {item.redacted_entities.length > 0 && (
                      <div className="text-amber-300 text-[10px]">DLP: {item.redacted_entities.join(', ')}</div>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-cyan-300">{item.firewall_latency_ms.toFixed(2)} ms</td>
                  <td className="px-3 py-2 font-mono text-slate-400 max-w-xs truncate">{item.prompt_preview}</td>
                  <td className="px-3 py-2 font-mono text-[10px] text-slate-500">{item.entry_hash.slice(0, 12)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Least-Privilege Policy Sandbox */}
      {policy && (
        <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-emerald-400" /> Least-Privilege Role Allowlist Manifest
            </h3>
            <div className="space-y-2 text-xs font-mono">
              {Object.entries(policy.allowlist).map(([tool, roles]) => (
                <div key={tool} className="flex justify-between rounded-lg bg-slate-950 px-3 py-2 border border-slate-800">
                  <span className="text-cyan-300">{tool}</span>
                  <span className="text-slate-300">{roles.join(', ')}</span>
                </div>
              ))}
              <div className="rounded-lg bg-rose-950/30 border border-rose-500/30 px-3 py-2 text-rose-200">
                Default-Deny Tools: {policy.default_deny.join(', ')}
              </div>
              <div className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-300">
                SQL Allow: {policy.allowed_sql_tables.join(', ')} | Forbidden: {policy.forbidden_sql_tables.join(', ')}
              </div>
            </div>
          </div>

          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Wrench className="w-4 h-4 text-cyan-400" /> Live Tool-Policy Sandbox
            </h3>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <select
                value={toolName}
                onChange={(e) => setToolName(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
              >
                <option value="query_sql">query_sql</option>
                <option value="read_doc">read_doc</option>
                <option value="send_email">send_email</option>
                <option value="shell_exec">shell_exec</option>
              </select>
              <select
                value={toolRole}
                onChange={(e) => setToolRole(e.target.value as RoleType)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
              >
                <option value="guest">role: guest</option>
                <option value="analyst">role: analyst</option>
                <option value="admin">role: admin</option>
              </select>
            </div>
            <textarea
              value={toolArgJson}
              onChange={(e) => setToolArgJson(e.target.value)}
              rows={2}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-200"
            />
            <button
              type="button"
              onClick={handleTestTool}
              className="rounded-lg bg-cyan-500/20 border border-cyan-400/50 px-3.5 py-1.5 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 transition"
            >
              Validate Tool Call Against Policy
            </button>
            {toolResult && (
              <div
                className={`rounded-lg border p-3 text-xs font-mono ${
                  toolResult.allowed
                    ? 'border-emerald-500/40 bg-emerald-950/20 text-emerald-200'
                    : 'border-rose-500/40 bg-rose-950/20 text-rose-200'
                }`}
              >
                <div>{toolResult.allowed ? 'ALLOWED' : 'DENIED'} — {toolResult.reason}</div>
                <div className="text-[10px] opacity-75 mt-1">Digest: {toolResult.policy_digest}</div>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
