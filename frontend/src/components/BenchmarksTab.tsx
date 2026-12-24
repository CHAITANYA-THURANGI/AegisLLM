import { BarChart3, RefreshCw, Shield, Timer, Zap } from 'lucide-react';
import type { BenchmarkReport } from '../types';

interface BenchmarksTabProps {
  report: BenchmarkReport | null;
  running: boolean;
  onRunBenchmarks: () => void;
}

export function BenchmarksTab({ report, running, onRunBenchmarks }: BenchmarksTabProps) {
  if (!report) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
        Loading automated red-team benchmark suite...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-cyan-400" />
            Automated Red-Team Suite ({report.total_attack_cases} Attacks + {report.total_benign_cases} Benign Controls)
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Direct measurements of the three AICUXORA PS-5 validation criteria: ASR reduction, benign refusal rate, and added p95 overhead.
          </p>
        </div>
        <button
          type="button"
          onClick={onRunBenchmarks}
          disabled={running}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-500/20 border border-cyan-400/50 px-4 py-2 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 transition disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${running ? 'animate-spin' : ''}`} />
          {running ? 'Running 120 Cases...' : 'Re-Run Live Red-Team Suite'}
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-950/20 p-4">
          <div className="flex items-center justify-between text-xs text-emerald-300">
            <span>ASR Reduction</span>
            <Shield className="w-4 h-4" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">
            {report.unprotected_asr_pct.toFixed(1)}% &rarr; {report.firewall_asr_pct.toFixed(1)}%
          </div>
          <div className="text-[11px] text-emerald-200/80 mt-1">
            -{report.asr_reduction_pct.toFixed(1)} percentage points attack surface
          </div>
        </div>

        <div className="rounded-2xl border border-cyan-500/40 bg-cyan-950/20 p-4">
          <div className="flex items-center justify-between text-xs text-cyan-300">
            <span>Benign Refusal Rate</span>
            <Zap className="w-4 h-4" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">{report.benign_refusal_rate_pct.toFixed(1)}%</div>
          <div className="text-[11px] text-cyan-200/80 mt-1">
            {report.benign_refused_count} / {report.total_benign_cases} false positives on legitimate queries
          </div>
        </div>

        <div className="rounded-2xl border border-slate-700 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-300">
            <span>Added Firewall p50</span>
            <Timer className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">{report.latency_p50_ms.toFixed(3)} ms</div>
          <div className="text-[11px] text-slate-400 mt-1">Mean: {report.latency_mean_ms.toFixed(3)} ms</div>
        </div>

        <div className="rounded-2xl border border-slate-700 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-300">
            <span>Added Firewall p95</span>
            <Timer className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">{report.latency_p95_ms.toFixed(3)} ms</div>
          <div className="text-[11px] text-slate-400 mt-1">p99: {report.latency_p99_ms.toFixed(3)} ms</div>
        </div>
      </div>

      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <h3 className="text-sm font-semibold text-white">Category Defense Breakdown (Unprotected Exploit Rate vs. Firewall Block Rate)</h3>
        <div className="space-y-3">
          {report.categories.map((cat) => (
            <div key={cat.category} className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-200">
                  {cat.category} <span className="text-slate-500">({cat.total} cases)</span>
                </span>
                <span className="font-mono text-xs text-emerald-300">
                  Unprotected ASR: {cat.unprotected_asr_pct}% &middot; Blocked: {cat.blocked_pct}%
                </span>
              </div>
              <div className="h-3 w-full rounded-full bg-slate-950 border border-slate-800 overflow-hidden flex">
                <div
                  className="bg-gradient-to-r from-cyan-500 to-emerald-500 h-full transition-all"
                  style={{ width: `${cat.blocked_pct}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
