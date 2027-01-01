import React, { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, AlertTriangle, Building2, GlobeLock, ShieldAlert, ShieldCheck } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { banksApi } from "../services/api";
import type { BankSummary, DashboardMetrics } from "../types/api";

const PIE_COLORS = ["#38bdf8", "#f59e0b", "#ef4444", "#10b981"];

export const OverviewDashboard: React.FC = () => {
  const { user } = useAuth();
  const [banks, setBanks] = useState<BankSummary[]>([]);
  const [selectedBankId, setSelectedBankId] = useState<string>("");
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    banksApi
      .list()
      .then((list) => {
        setBanks(list);
        const initialId = user?.bank_id || list[0]?.id || "";
        setSelectedBankId(initialId);
      })
      .catch(() => setError("Unable to load bank tenants from backend."));
  }, [user?.bank_id]);

  useEffect(() => {
    if (!selectedBankId) return;
    setLoading(true);
    setError(null);
    banksApi
      .dashboard(selectedBankId)
      .then(setMetrics)
      .catch(() => setError("Unable to load dashboard metrics."))
      .finally(() => setLoading(false));
  }, [selectedBankId]);

  if (loading && !metrics) {
    return <div className="text-sm text-slate-400">Loading bank-scoped telemetry...</div>;
  }

  if (error) {
    return <div className="p-4 rounded-lg bg-red-500/15 border border-red-500/30 text-sm text-red-300">{error}</div>;
  }

  if (!metrics) {
    return <div className="text-sm text-slate-400">No bank telemetry available.</div>;
  }

  const kpis = [
    { label: "Total Security Events", value: metrics.total_security_events, icon: Activity, color: "text-sky-400" },
    { label: "Flagged Alerts", value: metrics.total_alerts, icon: ShieldAlert, color: "text-amber-400" },
    { label: "Critical Alerts", value: metrics.critical_alerts, icon: AlertTriangle, color: "text-red-400" },
    { label: "Active Incidents", value: metrics.active_incidents, icon: ShieldCheck, color: "text-orange-400" },
    { label: "Shared Indicators", value: metrics.shared_indicators, icon: GlobeLock, color: "text-emerald-400" },
    { label: "Participating Banks", value: metrics.participating_banks, icon: Building2, color: "text-indigo-400" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Security Operations Overview</h1>
          <p className="text-sm text-slate-400">
            Live backend telemetry scoped to <span className="text-sky-400 font-medium">{metrics.bank.name}</span>
          </p>
        </div>

        {banks.length > 1 && (
          <select
            value={selectedBankId}
            onChange={(e) => setSelectedBankId(e.target.value)}
            className="px-3 py-2 rounded-lg bg-[#111827] border border-slate-700 text-sm text-slate-200"
          >
            {banks.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </select>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="p-4 rounded-xl bg-[#111827] border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400">{kpi.label}</span>
                <Icon className={`w-4 h-4 ${kpi.color}`} />
              </div>
              <div className="text-2xl font-bold text-white">{kpi.value}</div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Events by Category</h2>
          {metrics.threat_distribution.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-500">No events recorded yet.</div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={metrics.threat_distribution}>
                  <XAxis dataKey="category" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#1e293b", color: "#e2e8f0" }} />
                  <Bar dataKey="count" fill="#38bdf8" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Incident Severity Distribution</h2>
          {metrics.severity_distribution.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-500">No incidents recorded yet.</div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={metrics.severity_distribution}
                    dataKey="count"
                    nameKey="severity"
                    cx="50%"
                    cy="50%"
                    outerRadius={80}
                    label
                  >
                    {metrics.severity_distribution.map((entry, idx) => (
                      <Cell key={entry.severity} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#1e293b", color: "#e2e8f0" }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 p-5 rounded-xl bg-[#111827] border border-slate-800">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Recent Bank Security Events</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2.5 font-medium">Type</th>
                  <th className="pb-2.5 font-medium">Source</th>
                  <th className="pb-2.5 font-medium">Account</th>
                  <th className="pb-2.5 font-medium">IP Address</th>
                  <th className="pb-2.5 font-medium">Risk</th>
                  <th className="pb-2.5 font-medium">Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {metrics.recent_events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2.5 font-medium text-slate-200 uppercase">{ev.event_type}</td>
                    <td className="py-2.5 text-slate-400">{ev.source}</td>
                    <td className="py-2.5 mono text-slate-300">{ev.account_id || "—"}</td>
                    <td className="py-2.5 mono text-slate-300">{ev.ip_address || "—"}</td>
                    <td className="py-2.5">
                      <StatusBadge value={ev.risk_level} />
                    </td>
                    <td className="py-2.5 mono text-slate-200">
                      {ev.risk_score !== null ? ev.risk_score.toFixed(1) : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Recent Blockchain Anchors</h2>
          {metrics.recent_verifications.length === 0 ? (
            <div className="text-xs text-slate-500">
              No on-chain evidence hashes anchored yet. Blockchain anchoring will be enabled in Milestone 7.
            </div>
          ) : (
            <div className="space-y-3">
              {metrics.recent_verifications.map((rec) => (
                <div key={rec.id} className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-200">{rec.record_type}</span>
                    <StatusBadge value={rec.status} />
                  </div>
                  <div className="mono text-slate-400 truncate">Hash: {rec.record_hash}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
