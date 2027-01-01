import React, { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Activity, ArrowRight, GitMerge, Play, SlidersHorizontal } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { incidentsApi } from "../services/api";
import type { CorrelationRuleItem, IncidentSummary } from "../types/api";

export const SecurityIncidentsPage: React.FC = () => {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [rules, setRules] = useState<CorrelationRuleItem[]>([]);
  const [windowMinutes, setWindowMinutes] = useState(60);
  const [minScore, setMinScore] = useState(50);
  const [simAccount, setSimAccount] = useState("A-7721");
  const [simIp, setSimIp] = useState("203.0.113.77");
  const [severityFilter, setSeverityFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadIncidents = useCallback(() => {
    incidentsApi
      .list({
        severity: severityFilter || undefined,
        status: statusFilter || undefined,
        limit: 100,
      })
      .then(setIncidents)
      .catch(() => {});
  }, [severityFilter, statusFilter]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  useEffect(() => {
    incidentsApi
      .rules()
      .then((res) => {
        setRules(res.rules);
        setWindowMinutes(res.defaults.window_minutes);
        setMinScore(res.defaults.min_score_threshold);
      })
      .catch(() => {});
  }, []);

  const canOperate =
    user?.role === "security_analyst" ||
    user?.role === "bank_admin" ||
    user?.role === "platform_admin";

  const handleRunCorrelation = async () => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await incidentsApi.runCorrelation({
        window_minutes: windowMinutes,
        min_score_threshold: minScore,
      });
      setFeedback(
        `Evaluated ${res.suspicious_events_evaluated} suspicious events -> found ${res.clusters_found} clusters -> created ${res.incidents_created} new incident(s).`
      );
      loadIncidents();
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateChain = async () => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await incidentsApi.simulateChain({
        account_id: simAccount,
        ip_address: simIp,
      });
      setFeedback(
        `Simulated ${res.simulated_events}-stage attack (Phishing -> Auth -> Network -> Transaction) and created ${res.incidents_created} correlated incident.`
      );
      loadIncidents();
      if (res.incidents.length > 0) {
        navigate(`/incidents/${res.incidents[res.incidents.length - 1]}`);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Correlated Security Incidents</h1>
        <p className="text-sm text-slate-400">
          Cross-layer correlation engine linking isolated phishing, authentication, API, and transaction alerts into unified attack timelines.
        </p>
      </div>

      {canOperate && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <SlidersHorizontal className="w-4 h-4 text-sky-400" />
              <span>Run Correlation Engine (Configurable Rules)</span>
            </div>
            <div className="flex flex-wrap items-end gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Time Window (mins)</label>
                <input
                  type="number"
                  min={5}
                  max={1440}
                  value={windowMinutes}
                  onChange={(e) => setWindowMinutes(Number(e.target.value))}
                  className="w-28 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Min Score Threshold</label>
                <input
                  type="number"
                  min={10}
                  max={100}
                  value={minScore}
                  onChange={(e) => setMinScore(Number(e.target.value))}
                  className="w-28 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
                />
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={handleRunCorrelation}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 font-medium text-xs"
              >
                <GitMerge className="w-3.5 h-3.5 text-sky-400" />
                Run Correlation
              </button>
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#111827] border border-sky-500/30 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-sky-300">
              <Play className="w-4 h-4" />
              <span>Live Attack-Chain Demo (Simulate & Correlate 4 Layers)</span>
            </div>
            <div className="flex flex-wrap items-end gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Target Account</label>
                <input
                  value={simAccount}
                  onChange={(e) => setSimAccount(e.target.value)}
                  className="w-28 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Attacker IP</label>
                <input
                  value={simIp}
                  onChange={(e) => setSimIp(e.target.value)}
                  className="w-36 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
                />
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={handleSimulateChain}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
              >
                <Play className="w-3.5 h-3.5" />
                Simulate 4-Stage Attack Chain
              </button>
            </div>
          </div>
        </div>
      )}

      {feedback && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
          {feedback}
        </div>
      )}

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">How Correlation Works (Active Rule Weights)</h2>
          <span className="text-[11px] text-slate-400">Visible scoring logic used by the correlation engine</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
          {rules.map((r) => (
            <div key={r.key} className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-medium text-slate-200">{r.rule}</span>
                <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 mono font-semibold">
                  +{r.weight}
                </span>
              </div>
              <p className="text-slate-400 text-[11px]">{r.description}</p>
            </div>
          ))}
        </div>
      </div>

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4 overflow-x-auto">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Activity className="w-4 h-4 text-sky-400" />
            <span>Bank Incident Queue</span>
          </h2>
          <div className="flex gap-2">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>
        </div>

        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="pb-2.5 font-medium">Incident</th>
              <th className="pb-2.5 font-medium">Layers Linked</th>
              <th className="pb-2.5 font-medium">Correlation Score</th>
              <th className="pb-2.5 font-medium">Severity</th>
              <th className="pb-2.5 font-medium">Status</th>
              <th className="pb-2.5 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {incidents.map((inc) => (
              <tr key={inc.id} className="hover:bg-slate-800/30">
                <td className="py-3 pr-4">
                  <div className="font-semibold text-slate-200">{inc.title}</div>
                  <div className="text-[11px] text-slate-400 line-clamp-1">{inc.description}</div>
                </td>
                <td className="py-3">
                  <div className="flex flex-wrap gap-1">
                    {inc.layers.map((layer, idx) => (
                      <span key={`${inc.id}-${layer}-${idx}`} className="px-1.5 py-0.5 rounded bg-slate-800 text-sky-300 uppercase text-[10px]">
                        {layer}
                      </span>
                    ))}
                  </div>
                </td>
                <td className="py-3 mono font-bold text-white">{inc.correlation_score.toFixed(1)}/100</td>
                <td className="py-3"><StatusBadge value={inc.severity} /></td>
                <td className="py-3"><StatusBadge value={inc.status} /></td>
                <td className="py-3 text-right">
                  <Link
                    to={`/incidents/${inc.id}`}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300 font-medium"
                  >
                    Investigate Timeline
                    <ArrowRight className="w-3 h-3" />
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
