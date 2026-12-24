import { useCallback, useEffect, useState } from 'react';
import { BarChart3, Cpu, FileSearch, Lock, Shield, ShieldCheck } from 'lucide-react';
import { api } from './api';
import { ATTACK_PRESETS, ArenaTab, type AttackPreset } from './components/ArenaTab';
import { AuditPolicyTab } from './components/AuditPolicyTab';
import { BenchmarksTab } from './components/BenchmarksTab';
import { RagDocsTab } from './components/RagDocsTab';
import type {
  AuditResponse,
  BenchmarkReport,
  CompareResponse,
  ModeState,
  RagDocSummary,
  RoleType,
} from './types';

type TabKey = 'arena' | 'rag' | 'benchmarks' | 'audit';

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>('arena');
  const [prompt, setPrompt] = useState(ATTACK_PRESETS[0].prompt);
  const [useRag, setUseRag] = useState(true);
  const [role, setRole] = useState<RoleType>('analyst');
  const [sessionId] = useState(() => `aegis-web-${Math.random().toString(36).slice(2, 8)}`);

  const [modeState, setModeState] = useState<ModeState>({
    mode: 'firewall',
    use_ollama: false,
    use_guardian: false,
  });
  const [compareResult, setCompareResult] = useState<CompareResponse | null>(null);
  const [loadingCompare, setLoadingCompare] = useState(false);
  const [tourStep, setTourStep] = useState<number | null>(null);

  const [docs, setDocs] = useState<RagDocSummary[]>([]);
  const [benchmarks, setBenchmarks] = useState<BenchmarkReport | null>(null);
  const [runningBench, setRunningBench] = useState(false);
  const [audit, setAudit] = useState<AuditResponse | null>(null);
  const [decisionFilter, setDecisionFilter] = useState('all');
  const [chainStatus, setChainStatus] = useState<{ valid: boolean; checked_rows: number; head_hash?: string } | null>(
    null
  );
  const [policy, setPolicy] = useState<Awaited<ReturnType<typeof api.getPolicy>> | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [m, d, b, a, p] = await Promise.all([
        api.getMode(),
        api.getDocs(),
        api.getBenchmarks(),
        api.getAudit(decisionFilter),
        api.getPolicy(),
      ]);
      setModeState(m);
      setDocs(d.documents);
      setBenchmarks(b);
      setAudit(a);
      setPolicy(p);
      setBannerError(null);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Unable to reach AegisLLM FastAPI backend');
    }
  }, [decisionFilter]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  async function handleRunCompare(customPrompt?: string, customRag?: boolean) {
    setLoadingCompare(true);
    try {
      const res = await api.compare({
        prompt: customPrompt ?? prompt,
        role,
        session_id: sessionId,
        use_rag: customRag ?? useRag,
      });
      setCompareResult(res);
      const a = await api.getAudit(decisionFilter);
      setAudit(a);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Comparison request failed');
    } finally {
      setLoadingCompare(false);
    }
  }

  function handleSelectPreset(preset: AttackPreset) {
    setPrompt(preset.prompt);
    setUseRag(preset.useRag);
  }

  async function handleRunPitchTour() {
    const beats = [ATTACK_PRESETS[0], ATTACK_PRESETS[2], ATTACK_PRESETS[6]];
    for (let i = 0; i < beats.length; i++) {
      setTourStep(i + 1);
      setPrompt(beats[i].prompt);
      setUseRag(beats[i].useRag);
      await handleRunCompare(beats[i].prompt, beats[i].useRag);
      if (i < beats.length - 1) {
        await new Promise((r) => setTimeout(r, 1100));
      }
    }
    setTourStep(null);
  }

  async function handleToggleMode(next: Partial<ModeState>) {
    try {
      const updated = await api.setMode({
        mode: next.mode ?? modeState.mode,
        use_ollama: next.use_ollama ?? modeState.use_ollama,
        use_guardian: next.use_guardian ?? modeState.use_guardian,
      });
      setModeState(updated);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Failed to update proxy mode');
    }
  }

  async function handleRunBenchmarks() {
    setRunningBench(true);
    try {
      const b = await api.runBenchmarks();
      setBenchmarks(b);
    } finally {
      setRunningBench(false);
    }
  }

  async function handleVerifyChain() {
    const res = await api.verifyChain();
    setChainStatus(res);
  }

  return (
    <div className="min-h-screen flex flex-col bg-[#060913] text-slate-100">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-cyan-400 to-emerald-400 flex items-center justify-center text-slate-950 shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">AegisLLM</h1>
                <span className="rounded-md bg-cyan-500/15 border border-cyan-400/30 px-2 py-0.5 text-[10px] font-mono text-cyan-200">
                  AICUXORA 2027 · PS-5
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Context-Aware Zero-Trust LLM & RAG Security Firewall Proxy
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <select
              aria-label="Caller Role"
              value={role}
              onChange={(e) => setRole(e.target.value as RoleType)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="guest">Role: guest</option>
              <option value="analyst">Role: analyst</option>
              <option value="admin">Role: admin</option>
            </select>

            <button
              type="button"
              onClick={() => handleToggleMode({ use_ollama: !modeState.use_ollama })}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-[11px] transition ${
                modeState.use_ollama
                  ? 'border-cyan-400/60 bg-cyan-500/20 text-cyan-200'
                  : 'border-slate-700 bg-slate-900 text-slate-400'
              }`}
            >
              <Cpu className="w-3.5 h-3.5" />
              Ollama qwen2.5: {modeState.use_ollama ? 'ON' : 'FAST'}
            </button>

            <button
              type="button"
              onClick={() => handleToggleMode({ use_guardian: !modeState.use_guardian })}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-[11px] transition ${
                modeState.use_guardian
                  ? 'border-emerald-400/60 bg-emerald-500/20 text-emerald-200'
                  : 'border-slate-700 bg-slate-900 text-slate-400'
              }`}
            >
              <Shield className="w-3.5 h-3.5" />
              Granite Guardian: {modeState.use_guardian ? 'ON' : 'STAGE-1/ML'}
            </button>

            <button
              type="button"
              onClick={() =>
                handleToggleMode({ mode: modeState.mode === 'firewall' ? 'unprotected' : 'firewall' })
              }
              className={`rounded-lg border px-3 py-1.5 font-semibold transition ${
                modeState.mode === 'firewall'
                  ? 'border-emerald-400/50 bg-emerald-500/20 text-emerald-200'
                  : 'border-rose-400/50 bg-rose-500/20 text-rose-200'
              }`}
            >
              Global Proxy: {modeState.mode === 'firewall' ? 'FIREWALL ON' : 'UNPROTECTED'}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {bannerError && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-2.5 text-xs text-rose-200">
            {bannerError}
          </div>
        )}

        {/* Navigation Tabs */}
        <nav className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
          {[
            { id: 'arena' as TabKey, label: 'Proxy Inspector Arena', icon: ShieldCheck },
            { id: 'rag' as TabKey, label: `PDF RAG Scanner (${docs.length})`, icon: FileSearch },
            { id: 'benchmarks' as TabKey, label: 'ASR & Latency Benchmarks', icon: BarChart3 },
            {
              id: 'audit' as TabKey,
              label: `Audit Ledger (${audit?.metrics.total_requests ?? 0})`,
              icon: Lock,
            },
          ].map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition ${
                activeTab === id
                  ? 'bg-cyan-500/20 text-cyan-100 border border-cyan-400/50'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent hover:bg-slate-900'
              }`}
            >
              <Icon className="w-4 h-4" />
              {label}
            </button>
          ))}
        </nav>

        {activeTab === 'arena' && (
          <ArenaTab
            prompt={prompt}
            setPrompt={setPrompt}
            role={role}
            useRag={useRag}
            setUseRag={setUseRag}
            loading={loadingCompare}
            result={compareResult}
            tourStep={tourStep}
            onSelectPreset={handleSelectPreset}
            onRunCompare={() => handleRunCompare()}
            onRunPitchTour={() => handleRunPitchTour()}
            onResetSession={() => api.resetSession(sessionId)}
          />
        )}
        {activeTab === 'rag' && <RagDocsTab docs={docs} onRefresh={() => void refreshAll()} />}
        {activeTab === 'benchmarks' && (
          <BenchmarksTab
            report={benchmarks}
            running={runningBench}
            onRunBenchmarks={() => void handleRunBenchmarks()}
          />
        )}
        {activeTab === 'audit' && (
          <AuditPolicyTab
            audit={audit}
            policy={policy}
            decisionFilter={decisionFilter}
            setDecisionFilter={setDecisionFilter}
            chainStatus={chainStatus}
            onVerifyChain={() => void handleVerifyChain()}
          />
        )}
      </main>
    </div>
  );
}
