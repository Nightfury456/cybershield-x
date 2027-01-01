import React, { useCallback, useEffect, useState } from "react";
import { Network } from "lucide-react";
import { ModelBenchmarkCard } from "../components/ModelBenchmarkCard";
import { StatusBadge } from "../components/StatusBadge";
import { detectionApi, eventsApi } from "../services/api";
import type { ModelMetricsResponse, NetworkPredictResponse, SecurityEventSummary } from "../types/api";

export const NetworkMonitoringPage: React.FC = () => {
  const [form, setForm] = useState({
    account_id: "A-1042",
    ip_address: "203.0.113.45",
    endpoint: "/api/v1/beneficiary/add",
    requests_per_min: 92,
    failed_auth_count: 16,
    http_4xx_ratio: 0.65,
    bytes_per_sec: 34000,
    unique_endpoints_accessed: 4,
    unusual_geo: true,
    off_hours: true,
    persist: true,
  });
  const [result, setResult] = useState<NetworkPredictResponse | null>(null);
  const [recentEvents, setRecentEvents] = useState<SecurityEventSummary[]>([]);
  const [metrics, setMetrics] = useState<ModelMetricsResponse | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadNetworkEvents = useCallback(() => {
    eventsApi.list({ event_type: "network", limit: 20 }).then(setRecentEvents).catch(() => {});
  }, []);

  useEffect(() => {
    loadNetworkEvents();
    detectionApi.networkMetrics().then(setMetrics).catch(() => {});
  }, [loadNetworkEvents]);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await detectionApi.analyzeNetwork(form);
      setResult(res);
      if (form.persist) loadNetworkEvents();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Network & API Threat Monitoring</h1>
        <p className="text-sm text-slate-400">
          CIC-IDS2017 & banking API traffic anomaly detection with attack category classification.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <form onSubmit={handleAnalyze} className="xl:col-span-2 p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Network className="w-4 h-4 text-sky-400" />
              <span>Analyze API / Network Flow</span>
            </h2>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() =>
                  setForm((f) => ({
                    ...f,
                    endpoint: "/api/v1/auth/login",
                    requests_per_min: 115,
                    failed_auth_count: 24,
                    http_4xx_ratio: 0.85,
                    unusual_geo: true,
                    off_hours: true,
                  }))
                }
                className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300"
              >
                Brute Force Burst
              </button>
              <button
                type="button"
                onClick={() =>
                  setForm((f) => ({
                    ...f,
                    endpoint: "/api/v1/accounts/summary",
                    requests_per_min: 10,
                    failed_auth_count: 0,
                    http_4xx_ratio: 0.02,
                    unusual_geo: false,
                    off_hours: false,
                  }))
                }
                className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300"
              >
                Normal API Traffic
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Source IP</label>
              <input
                value={form.ip_address}
                onChange={(e) => setForm({ ...form, ip_address: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Endpoint</label>
              <input
                value={form.endpoint}
                onChange={(e) => setForm({ ...form, endpoint: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Requests / Min</label>
              <input
                type="number"
                value={form.requests_per_min}
                onChange={(e) => setForm({ ...form, requests_per_min: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Failed Auths</label>
              <input
                type="number"
                value={form.failed_auth_count}
                onChange={(e) => setForm({ ...form, failed_auth_count: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">HTTP 4xx Ratio</label>
              <input
                type="number"
                step="0.05"
                min={0}
                max={1}
                value={form.http_4xx_ratio}
                onChange={(e) => setForm({ ...form, http_4xx_ratio: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Unique Endpoints</label>
              <input
                type="number"
                value={form.unique_endpoints_accessed}
                onChange={(e) => setForm({ ...form, unique_endpoints_accessed: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={form.unusual_geo}
                  onChange={(e) => setForm({ ...form, unusual_geo: e.target.checked })}
                />
                <span>Unusual Geo</span>
              </label>
            </div>
            <div className="flex items-end pb-2">
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={form.off_hours}
                  onChange={(e) => setForm({ ...form, off_hours: e.target.checked })}
                />
                <span>Off-Hours</span>
              </label>
            </div>
          </div>

          <div className="flex items-center justify-between">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={form.persist}
                onChange={(e) => setForm({ ...form, persist: e.target.checked })}
              />
              <span>Log network anomaly event to bank workspace</span>
            </label>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
            >
              {submitting ? "Scoring..." : "Analyze Network Flow"}
            </button>
          </div>
        </form>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Detection Result</h2>
          {!result ? (
            <div className="text-xs text-slate-500">Analyze a flow to inspect attack category and drivers.</div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-lg font-bold uppercase text-white">{result.attack_category}</span>
                <StatusBadge value={result.risk_level} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Risk Score</div>
                  <div className="text-lg font-bold mono text-white">{result.risk_score}/100</div>
                </div>
                <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Confidence</div>
                  <div className="text-lg font-bold mono text-white">{(result.confidence * 100).toFixed(1)}%</div>
                </div>
              </div>
              <div className="space-y-1">
                <div className="text-slate-400 font-medium">Top Feature Drivers:</div>
                {Object.entries(result.top_contributions).map(([k, v]) => (
                  <div key={k} className="flex justify-between mono text-slate-300">
                    <span>{k}</span>
                    <span className={v >= 0 ? "text-red-400" : "text-emerald-400"}>{v.toFixed(4)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200 mb-3">Recent Bank Network & API Events</h2>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="pb-2 font-medium">Timestamp</th>
              <th className="pb-2 font-medium">Source</th>
              <th className="pb-2 font-medium">Account</th>
              <th className="pb-2 font-medium">IP Address</th>
              <th className="pb-2 font-medium">Risk</th>
              <th className="pb-2 font-medium">Score</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {recentEvents.map((ev) => (
              <tr key={ev.id}>
                <td className="py-2 mono text-slate-400">{new Date(ev.occurred_at).toLocaleString()}</td>
                <td className="py-2 text-slate-300">{ev.source}</td>
                <td className="py-2 mono text-slate-300">{ev.account_id || "—"}</td>
                <td className="py-2 mono text-slate-300">{ev.ip_address || "—"}</td>
                <td className="py-2"><StatusBadge value={ev.risk_level} /></td>
                <td className="py-2 mono">{ev.risk_score?.toFixed(1) ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <ModelBenchmarkCard title="Network & API Anomaly Model Benchmark" metrics={metrics} />
    </div>
  );
};
