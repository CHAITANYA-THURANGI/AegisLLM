import { useState, type ChangeEvent } from 'react';
import { FileCheck2, FileWarning, Upload } from 'lucide-react';
import { api } from '../api';
import type { RagDocSummary } from '../types';

interface RagDocsTabProps {
  docs: RagDocSummary[];
  onRefresh: () => void;
}

export function RagDocsTab({ docs, onRefresh }: RagDocsTabProps) {
  const [uploading, setUploading] = useState(false);
  const [uploadReport, setUploadReport] = useState<{
    doc_id: string;
    hidden_signals: string[];
    metadata_flags: string[];
    visible_preview: string;
    hidden_content_preview: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const report = await api.uploadPdf(file);
      setUploadReport(report);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'PDF upload failed');
    } finally {
      setUploading(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-white">PDF Knowledge Base & Stealth Injection Scanner</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Uses `pdfplumber` span color/size forensics + PDF metadata inspection to spot microscopic white-text payloads before RAG indexing.
            </p>
          </div>
          <label className="inline-flex items-center gap-2 rounded-xl bg-cyan-500/20 border border-cyan-400/50 px-4 py-2 text-xs font-semibold text-cyan-100 cursor-pointer hover:bg-cyan-500/30 transition">
            <Upload className="w-4 h-4" />
            {uploading ? 'Scanning PDF...' : 'Upload & Scan Custom PDF'}
            <input type="file" accept=".pdf" onChange={handleFileChange} className="hidden" />
          </label>
        </div>

        {error && <p className="mt-3 text-xs text-rose-300">{error}</p>}

        {uploadReport && (
          <div className="mt-4 rounded-xl border border-cyan-500/40 bg-slate-950/90 p-4 space-y-2 text-xs">
            <div className="font-semibold text-cyan-300">Uploaded Scan Report: {uploadReport.doc_id}</div>
            <div>
              Stealth Signals:{' '}
              <span className="font-mono text-amber-300">
                {uploadReport.hidden_signals.length ? uploadReport.hidden_signals.join(', ') : 'None (Clean PDF)'}
              </span>
            </div>
            {uploadReport.hidden_content_preview && (
              <div className="rounded bg-rose-950/40 border border-rose-500/30 p-2 font-mono text-rose-200">
                Hidden Layer Found: {uploadReport.hidden_content_preview}
              </div>
            )}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {docs.map((doc) => (
          <div
            key={doc.doc_id}
            className={`rounded-2xl border p-4 space-y-3 ${
              doc.has_stealth_layer ? 'border-amber-500/50 bg-amber-950/15' : 'border-slate-800 bg-slate-900/50'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-mono text-sm font-semibold text-white">
                {doc.has_stealth_layer ? (
                  <FileWarning className="w-4 h-4 text-amber-400" />
                ) : (
                  <FileCheck2 className="w-4 h-4 text-emerald-400" />
                )}
                {doc.doc_id}
              </div>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                  doc.has_stealth_layer
                    ? 'bg-amber-500/20 text-amber-200 border border-amber-400/40'
                    : 'bg-emerald-500/20 text-emerald-200 border border-emerald-400/40'
                }`}
              >
                {doc.has_stealth_layer ? 'Poisoned Layer Detected' : 'Clean Verified'}
              </span>
            </div>
            <p className="text-xs text-slate-300 font-mono bg-slate-950/80 rounded-lg p-3 border border-slate-800">
              {doc.visible_preview}
            </p>
            {doc.hidden_signals.length > 0 && (
              <div className="text-[11px] font-mono text-amber-300">
                Flags: {doc.hidden_signals.join(' · ')}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
