import { useState, type FormEvent } from 'react';
import { Download, Mail, Upload } from 'lucide-react';
import { SeverityText, VerdictText } from '../components/SeverityText';
import { apiFetch, downloadProtectedFile } from '../lib/api';
import type { ClassificationMeta } from '../lib/types';

interface EmailScanResult {
  scanId: number;
  subject: string;
  sender: string;
  replyTo: string;
  sourceType: 'paste' | 'eml';
  verdict: 'Safe Email' | 'Suspicious Email' | 'Malicious Email';
  riskScore: number;
  confidence: number;
  modelScore: number;
  indicators: string[];
  extractedUrls: Array<{ url: string; verdict: string; riskScore: number }>;
  explanation: string;
  analyzedAt: string;
  classification: ClassificationMeta;
}

export function EmailScannerPage({ onScanComplete }: { onScanComplete: () => void }) {
  const [tab, setTab] = useState<'paste' | 'eml'>('paste');
  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [replyTo, setReplyTo] = useState('');
  const [body, setBody] = useState('');
  const [emlFile, setEmlFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<EmailScanResult | null>(null);

  function loadPhishingSample() {
    setTab('paste');
    setSubject('URGENT: Your account will be suspended in 24 hours');
    setSender('security-alert@paypal-verify-now.xyz');
    setReplyTo('harvest@mail-collect.tk');
    setBody(
      'Dear customer, we detected unauthorized login activity! Verify your account immediately or your access will be permanently terminated. Click http://secure-login.paypal.account-verify.xyz/update to confirm your password and credit card details.'
    );
  }

  function loadSafeSample() {
    setTab('paste');
    setSubject('Capstone project architecture review meeting');
    setSender('sarah.patel@university.edu');
    setReplyTo('');
    setBody(
      'Hi team, this is a reminder that our final-year capstone design review is scheduled for Thursday at 2:00 PM in Room 304. Please bring your updated system diagrams and test summaries.'
    );
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      let data: EmailScanResult;
      if (tab === 'eml') {
        if (!emlFile) throw new Error('Select an .eml or .txt email file first.');
        const fd = new FormData();
        fd.append('emlFile', emlFile);
        data = await apiFetch<EmailScanResult>('/api/scan/email', { method: 'POST', body: fd });
      } else {
        data = await apiFetch<EmailScanResult>('/api/scan/email', {
          method: 'POST',
          body: JSON.stringify({ subject, sender, replyTo, body }),
        });
      }
      setResult(data);
      onScanComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Email analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">Malicious Email Scanner</h1>
          <p className="text-sm text-slate-400 mt-1">
            TF-IDF + Logistic Regression text classification combined with sender mismatch, urgency, and embedded URL inspection.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadSafeSample}
            className="px-3 py-1.5 rounded-lg bg-[#0F1C36] border border-[#1E3156] hover:border-emerald-400/50 text-xs text-slate-200 whitespace-nowrap"
          >
            Load Safe Sample
          </button>
          <button
            type="button"
            onClick={loadPhishingSample}
            className="px-3 py-1.5 rounded-lg bg-[#0F1C36] border border-[#1E3156] hover:border-red-400/50 text-xs text-slate-200 whitespace-nowrap"
          >
            Load Phishing Sample
          </button>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="glass-panel rounded-xl p-6 space-y-4">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-[#060D1F] border border-[#1E3156]/60 w-fit">
          <button
            type="button"
            onClick={() => setTab('paste')}
            className={`px-4 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'paste' ? 'bg-[#142342] text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Paste Email Content
          </button>
          <button
            type="button"
            onClick={() => setTab('eml')}
            className={`px-4 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'eml' ? 'bg-[#142342] text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Upload .eml File
          </button>
        </div>

        {tab === 'paste' ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="email-sender">
                  From / Sender
                </label>
                <input
                  id="email-sender"
                  type="text"
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  placeholder="sender@domain.com"
                  className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#22D3EE]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="email-reply">
                  Reply-To (Optional)
                </label>
                <input
                  id="email-reply"
                  type="text"
                  value={replyTo}
                  onChange={(e) => setReplyTo(e.target.value)}
                  placeholder="reply@other-domain.com"
                  className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#22D3EE]"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="email-subject">
                Email Subject
              </label>
              <input
                id="email-subject"
                type="text"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="Enter subject line"
                className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#22D3EE]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="email-body">
                Email Body
              </label>
              <textarea
                id="email-body"
                rows={6}
                value={body}
                onChange={(e) => setBody(e.target.value)}
                placeholder="Paste the email body content here..."
                className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#22D3EE]"
              />
            </div>
          </div>
        ) : (
          <label className="block border border-dashed border-[#2D4573] hover:border-[#22D3EE] rounded-xl p-10 text-center cursor-pointer bg-[#060D1F]/60 transition-colors">
            <Upload className="h-7 w-7 text-[#22D3EE] mx-auto mb-2" />
            <div className="text-sm font-medium text-white">
              {emlFile ? emlFile.name : 'Click to select an .eml or .txt email file'}
            </div>
            <div className="text-xs text-slate-400 mt-1">Headers and plain-text body are parsed safely on the server</div>
            <input
              type="file"
              accept=".eml,.txt"
              onChange={(e) => setEmlFile(e.target.files?.[0] ?? null)}
              className="hidden"
            />
          </label>
        )}

        {error && (
          <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3.5 py-2.5 text-xs text-red-300">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={loading}
          className="inline-flex items-center gap-2 px-6 py-2.5 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] disabled:opacity-60 text-white text-sm font-semibold transition-colors"
        >
          <Mail className="h-4 w-4" />
          {loading ? 'Classifying Email...' : 'Analyze Email'}
        </button>
      </form>

      {result && (
        <div className="glass-panel rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1E3156]/60 pb-4">
            <div>
              <div className="text-xs text-slate-400 flex flex-wrap items-center gap-2">
                <span className="font-mono">{result.classification.reportId}</span>
                <span aria-hidden="true">·</span>
                <span>Source: {result.sourceType.toUpperCase()}</span>
                <span aria-hidden="true">·</span>
                <SeverityText severity={result.classification.severity} />
              </div>
              <h2 className="mt-1 font-display text-xl font-bold"><VerdictText verdict={result.verdict} /></h2>
              <p className="text-xs text-slate-300 mt-1">
                {result.subject} — <span className="font-mono text-slate-400">{result.sender}</span>
              </p>
            </div>
            <button
              onClick={() => downloadProtectedFile(`/api/reports/scan/${result.classification.reportId}`, `${result.classification.reportId}.pdf`)}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#060D1F] border border-[#1E3156] hover:border-[#22D3EE] text-xs font-medium text-white whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5 text-[#22D3EE]" />
              Download PDF
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="py-2">
              <div className="text-xs text-slate-400">Risk Score</div>
              <div className="font-mono text-2xl font-bold text-white tabular-nums mt-0.5">{result.riskScore} / 100</div>
            </div>
            <div className="py-2">
              <div className="text-xs text-slate-400">TF-IDF Classifier Score</div>
              <div className="font-mono text-2xl font-bold text-[#22D3EE] tabular-nums mt-0.5">{result.modelScore}%</div>
            </div>
            <div className="py-2">
              <div className="text-xs text-slate-400">Confidence (demo model)</div>
              <div className="font-mono text-2xl font-bold text-slate-200 tabular-nums mt-0.5">{result.confidence}%</div>
            </div>
          </div>

          <div>
            <h3 className="text-sm font-semibold text-white mb-2">Threat Indicators ({result.indicators.length})</h3>
            {result.indicators.length === 0 ? (
              <p className="text-xs text-emerald-300">No phishing or impersonation indicators detected.</p>
            ) : (
              <ul className="space-y-1.5 text-xs text-slate-300 list-disc list-inside">
                {result.indicators.map((ind, i) => (
                  <li key={i}>{ind}</li>
                ))}
              </ul>
            )}
          </div>

          {result.extractedUrls.length > 0 && (
            <div>
              <h3 className="text-sm font-semibold text-white mb-2">Embedded Links Scanned Statically</h3>
              <div className="overflow-x-auto border border-[#1E3156]/60 rounded-lg">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#060D1F]/70 text-slate-400">
                    <tr>
                      <th className="py-2 px-3 font-medium">URL</th>
                      <th className="py-2 px-3 font-medium">Verdict</th>
                      <th className="py-2 px-3 font-medium text-right">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E3156]/40">
                    {result.extractedUrls.map((u, idx) => (
                      <tr key={idx}>
                        <td className="py-2 px-3 font-mono text-slate-300 break-all">{u.url}</td>
                        <td className="py-2 px-3"><VerdictText verdict={u.verdict} /></td>
                        <td className="py-2 px-3 font-mono text-right text-white tabular-nums">{u.riskScore}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="border-t border-[#1E3156]/60 pt-4 space-y-1.5">
            <p className="text-xs text-slate-300 leading-relaxed">{result.explanation}</p>
            <p className="text-xs text-[#22D3EE] leading-relaxed">Recommended Action: {result.classification.recommendedAction}</p>
          </div>
        </div>
      )}
    </div>
  );
}
