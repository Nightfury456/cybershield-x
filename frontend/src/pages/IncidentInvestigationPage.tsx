import React, { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowDown, ArrowLeft, Bot, GitCommitHorizontal, Info } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { incidentsApi } from "../services/api";
import type { IncidentDetail } from "../types/api";

export const IncidentInvestigationPage: React.FC = () => {
  const { incidentId } = useParams<{ incidentId: string }>();
  const { user } = useAuth();
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [updating, setUpdating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadIncident = useCallback(() => {
    if (!incidentId) return;
    incidentsApi
      .detail(incidentId)
      .then(setIncident)
      .catch(() => setError("Unable to load incident timeline or access denied."));
  }, [incidentId]);

  useEffect(() => {
    loadIncident();
  }, [loadIncident]);

  const canUpdateStatus =
    user?.role === "security_analyst" ||
    user?.role === "bank_admin" ||
    user?.role === "platform_admin";

  const handleStatusChange = async (newStatus: string) => {
    if (!incidentId) return;
    setUpdating(true);
    try {
      await incidentsApi.updateStatus(incidentId, newStatus);
      loadIncident();
    } finally {
      setUpdating(false);
    }
  };

  if (error) {
    return <div className="p-4 rounded-xl bg-red-500/15 border border-red-500/30 text-sm text-red-300">{error}</div>;
  }

  if (!incident) {
    return <div className="text-sm text-slate-400">Loading correlated attack timeline...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <Link to="/incidents" className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:underline">
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Incidents Queue
          </Link>
          <h1 className="text-2xl font-semibold text-white">{incident.title}</h1>
          <p className="text-xs text-slate-400 mono">Incident ID: {incident.id}</p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <StatusBadge value={incident.severity} />
          <StatusBadge value={incident.status} />
          {canUpdateStatus && (
            <select
              disabled={updating}
              value={incident.status}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
            >
              <option value="open">Status: Open</option>
              <option value="investigating">Status: Investigating</option>
              <option value="resolved">Status: Resolved</option>
              <option value="false_positive">Status: False Positive</option>
            </select>
          )}
          <Link
            to={`/assistant?incidentId=${incident.id}`}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-300 text-xs font-medium"
          >
            <Bot className="w-3.5 h-3.5" />
            Investigate with AI Assistant
          </Link>
        </div>
      </div>

      <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2.5">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
        <div className="space-y-1">
          <div className="font-semibold">Evidence vs. Hypothesis Distinction</div>
          <div>{incident.epistemic_note}</div>
          <div className="flex flex-wrap gap-2 pt-1 text-[11px]">
            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-sky-300">1. Detected Event = ML Output</span>
            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-amber-300">2. Correlated Link = Shared Attribute + Weight</span>
            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-orange-300">3. Attack Sequence = Suspected Hypothesis</span>
            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-emerald-300">4. Confirmed Finding = Analyst Verified</span>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Chronological Attack-Chain Reconstruction</h2>
          {incident.timeline.map((step, idx) => (
            <div key={step.event_id} className="space-y-2">
              {idx > 0 && (
                <div className="flex items-center gap-2 pl-6 text-xs text-amber-300">
                  <ArrowDown className="w-4 h-4 text-sky-400" />
                  <span className="px-2.5 py-0.5 rounded-full bg-amber-500/10 border border-amber-500/30 mono text-[11px]">
                    Link (+{step.link_weight} pts): {step.link_reason}
                  </span>
                </div>
              )}

              <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="w-6 h-6 rounded-full bg-sky-500/20 border border-sky-500/40 text-sky-300 text-xs font-bold flex items-center justify-center">
                      {step.sequence_order}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300 uppercase text-xs font-semibold">
                      {step.event_type}
                    </span>
                    <span className="text-xs text-slate-400">{step.source}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="mono text-xs text-slate-400">
                      {new Date(step.occurred_at).toLocaleString()}
                    </span>
                    <StatusBadge value={step.risk_level} />
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                  <div><span className="text-slate-400">Account:</span> <span className="mono text-slate-200">{step.account_id || "—"}</span></div>
                  <div><span className="text-slate-400">IP:</span> <span className="mono text-slate-200">{step.ip_address || "—"}</span></div>
                  <div><span className="text-slate-400">Device:</span> <span className="mono text-slate-200">{step.device_id || "—"}</span></div>
                  <div><span className="text-slate-400">ML Risk:</span> <span className="mono text-white font-semibold">{step.risk_score?.toFixed(1) ?? "—"}/100</span></div>
                </div>

                {step.domain_or_url && (
                  <div className="text-xs mono text-red-300 truncate">URL: {step.domain_or_url}</div>
                )}

                {Object.keys(step.top_contributions || {}).length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {Object.entries(step.top_contributions).slice(0, 4).map(([k, v]) => (
                      <span key={k} className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[11px] mono text-slate-300">
                        {k}: {String(v)}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>

        <div className="space-y-4">
          <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
            <h2 className="text-sm font-semibold text-slate-200">Correlation Score Breakdown</h2>
            <div className="text-3xl font-bold text-white mono">{incident.correlation_score.toFixed(1)} / 100</div>
            <div className="text-xs text-slate-400">{incident.description}</div>
            <div className="pt-2 border-t border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-300">Evidence Reasons:</div>
              {incident.correlation_reasons.map((reason, i) => (
                <div key={i} className="flex items-start gap-2 text-xs text-slate-300">
                  <GitCommitHorizontal className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                  <span>{reason}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
