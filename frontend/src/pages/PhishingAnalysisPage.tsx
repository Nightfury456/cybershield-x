import React, { useEffect, useState } from "react";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { AlertCircle, CheckCircle2, MailWarning, ShieldAlert } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { detectionApi } from "../services/api";
import type { PhishingMetricsResponse, PhishingPredictResponse } from "../types/api";

const SAMPLE_URLS = [
  {
    label: "Suspicious KYC Spoof",
    url: "http://sbi-kyc-verify-88.xyz/login?session=9214&verify=1",
  },
  {
    label: "Suspicious IP Phish",
    url: "http://198.51.100.42/hdfc/account/verify/otp.php?token=4412",
  },
  {
    label: "Legitimate Bank Portal",
    url: "https://www.hdfcbank.com/personal-banking",
  },
];

export const PhishingAnalysisPage: React.FC = () => {
  const [url, setUrl] = useState(SAMPLE_URLS[0].url);
  const [accountId, setAccountId] = useState("A-1042");
  const [ipAddress, setIpAddress] = useState("203.0.113.45");
  const [persist, setPersist] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<PhishingPredictResponse | null>(null);
  const [metrics, setMetrics] = useState<PhishingMetricsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    detectionApi.phishingMetrics().then(setMetrics).catch(() => {});
  }, []);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await detectionApi.analyzePhishing({
        url,
        account_id: accountId || undefined,
        ip_address: ipAddress || undefined,
        persist,
      });
      setResult(res);
    } catch {
      setError("Failed to analyze URL. Verify backend is running.");
    } finally {
      setSubmitting(false);
    }
  };

  const contribData = result
    ? Object.entries(result.top_contributions).map(([feature, weight]) => ({
        feature,
        weight: Number(weight.toFixed(4)),
      }))
    : [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Phishing & URL Analysis</h1>
        <p className="text-sm text-slate-400">
          Real-time ML URL feature extraction and classification (Logistic Regression / Random Forest / XGBoost).
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <form onSubmit={handleAnalyze} className="xl:col-span-2 p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <MailWarning className="w-4 h-4 text-sky-400" />
              <span>Analyze Target URL</span>
            </h2>
            <div className="flex flex-wrap gap-1.5">
              {SAMPLE_URLS.map((s) => (
                <button
                  key={s.label}
                  type="button"
                  onClick={() => setUrl(s.url)}
                  className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300"
                >
                  {s.label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">URL</label>
            <input
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://..."
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-sm mono text-white focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Related Account ID (Optional)</label>
              <input
                value={accountId}
                onChange={(e) => setAccountId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Source IP (Optional)</label>
              <input
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs mono text-slate-200"
              />
            </div>
          </div>

          <div className="flex items-center justify-between pt-1">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={persist}
                onChange={(e) => setPersist(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900"
              />
              <span>Log scan as a bank Security Event & Detection Result</span>
            </label>

            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
            >
              {submitting ? "Scoring..." : "Run Phishing Model"}
            </button>
          </div>

          {error && <div className="text-xs text-red-400">{error}</div>}
        </form>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Inference Result</h2>
          {!result ? (
            <div className="text-xs text-slate-500">Submit a URL to inspect ML risk score and feature drivers.</div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  {result.prediction === "suspicious" ? (
                    <ShieldAlert className="w-5 h-5 text-red-400" />
                  ) : (
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  )}
                  <span className="text-lg font-bold uppercase text-white">{result.classification_label}</span>
                </div>
                <StatusBadge value={result.risk_level} />
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Risk Score</div>
                  <div className="text-xl font-bold text-white mono">{result.risk_score}/100</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Confidence</div>
                  <div className="text-xl font-bold text-white mono">{(result.confidence * 100).toFixed(1)}%</div>
                </div>
              </div>

              <div className="text-xs text-slate-400 space-y-1">
                <div>Model: <span className="mono text-sky-300">{result.model_name}</span></div>
                {result.is_synthetic_model && (
                  <div className="flex items-center gap-1.5 text-amber-300">
                    <AlertCircle className="w-3.5 h-3.5" />
                    <span>Trained on clearly labelled synthetic demo corpus</span>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {result && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="p-5 rounded-xl bg-[#111827] border border-slate-800">
            <h2 className="text-sm font-semibold text-slate-200 mb-4">Top Contributing URL Features</h2>
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={contribData} layout="vertical" margin={{ left: 30 }}>
                  <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                  <YAxis type="category" dataKey="feature" stroke="#94a3b8" fontSize={11} width={140} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#1e293b", color: "#e2e8f0" }} />
                  <Bar dataKey="weight" radius={[0, 4, 4, 0]}>
                    {contribData.map((entry) => (
                      <Cell key={entry.feature} fill={entry.weight >= 0 ? "#ef4444" : "#10b981"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="p-5 rounded-xl bg-[#111827] border border-slate-800">
            <h2 className="text-sm font-semibold text-slate-200 mb-3">Extracted Lexical Features</h2>
            <div className="grid grid-cols-2 gap-2 text-xs">
              {Object.entries(result.extracted_features).map(([key, val]) => (
                <div key={key} className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-900 border border-slate-800">
                  <span className="text-slate-400">{key}</span>
                  <span className="mono text-slate-200 font-medium">{String(val)}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {metrics && (
        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-200">Model Evaluation Benchmark</h2>
            <span className="text-xs text-slate-400">
              Dataset: <span className="mono text-sky-300">{metrics.dataset_source}</span> ({metrics.total_samples} samples, active: <span className="mono text-emerald-400">{metrics.selected_model}</span>)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2 font-medium">Model</th>
                  <th className="pb-2 font-medium">Accuracy</th>
                  <th className="pb-2 font-medium">Precision</th>
                  <th className="pb-2 font-medium">Recall</th>
                  <th className="pb-2 font-medium">F1-Score</th>
                  <th className="pb-2 font-medium">Confusion Matrix [[TN, FP], [FN, TP]]</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {Object.entries(metrics.models).map(([name, m]) => (
                  <tr key={name}>
                    <td className="py-2 mono font-medium text-slate-200">{name}</td>
                    <td className="py-2 mono">{(m.accuracy * 100).toFixed(2)}%</td>
                    <td className="py-2 mono">{(m.precision * 100).toFixed(2)}%</td>
                    <td className="py-2 mono">{(m.recall * 100).toFixed(2)}%</td>
                    <td className="py-2 mono text-sky-300 font-semibold">{(m.f1_score * 100).toFixed(2)}%</td>
                    <td className="py-2 mono text-slate-400">{JSON.stringify(m.confusion_matrix)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
