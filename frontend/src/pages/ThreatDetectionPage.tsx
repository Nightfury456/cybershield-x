import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { MailWarning, ShieldAlert } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { detectionApi } from "../services/api";
import type { DetectionResultItem } from "../types/api";

export const ThreatDetectionPage: React.FC = () => {
  const [results, setResults] = useState<DetectionResultItem[]>([]);
  const [prediction, setPrediction] = useState("");
  const [riskLevel, setRiskLevel] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    detectionApi
      .listResults({
        prediction: prediction || undefined,
        risk_level: riskLevel || undefined,
        limit: 100,
      })
      .then(setResults)
      .finally(() => setLoading(false));
  }, [prediction, riskLevel]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Threat Detection Results</h1>
          <p className="text-sm text-slate-400">
            Unified bank-scoped ML inference log across phishing and baseline detection engines.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            to="/phishing"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs"
          >
            <MailWarning className="w-3.5 h-3.5" />
            Open Phishing Scanner
          </Link>
          <select
            value={prediction}
            onChange={(e) => setPrediction(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          >
            <option value="">All Predictions</option>
            <option value="suspicious">Suspicious</option>
            <option value="benign">Benign</option>
          </select>
          <select
            value={riskLevel}
            onChange={(e) => setRiskLevel(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          >
            <option value="">All Risk Levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 overflow-x-auto">
        {loading ? (
          <div className="text-xs text-slate-400">Loading detection results...</div>
        ) : results.length === 0 ? (
          <div className="text-xs text-slate-500 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4" />
            <span>No detection results found for the selected filters.</span>
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2.5 font-medium">Created</th>
                <th className="pb-2.5 font-medium">Category</th>
                <th className="pb-2.5 font-medium">Model</th>
                <th className="pb-2.5 font-medium">Prediction</th>
                <th className="pb-2.5 font-medium">Confidence</th>
                <th className="pb-2.5 font-medium">Risk Score</th>
                <th className="pb-2.5 font-medium">Risk Level</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {results.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 mono text-slate-400">{new Date(r.created_at).toLocaleString()}</td>
                  <td className="py-2.5 uppercase text-slate-200 font-medium">{r.event_type || "—"}</td>
                  <td className="py-2.5 mono text-sky-300">{r.model_name}</td>
                  <td className="py-2.5 uppercase font-medium text-slate-200">{r.prediction}</td>
                  <td className="py-2.5 mono">{(r.confidence * 100).toFixed(1)}%</td>
                  <td className="py-2.5 mono font-semibold">{r.risk_score.toFixed(1)}</td>
                  <td className="py-2.5">
                    <StatusBadge value={r.risk_level} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
