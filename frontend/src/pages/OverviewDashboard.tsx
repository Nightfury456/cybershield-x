import React, { useCallback, useEffect, useState } from "react";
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
import { Activity, AlertTriangle, Building2, GlobeLock, Pause, Play, Radio, ShieldAlert, ShieldCheck } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { banksApi, eventsApi } from "../services/api";
import type { BankSummary, DashboardFilters, DashboardMetrics, SecurityEventDetail } from "../types/api";

const PIE_COLORS = ["#38bdf8", "#f59e0b", "#ef4444", "#10b981"];

export const OverviewDashboard: React.FC = () => {
  const { user } = useAuth();
  const [banks, setBanks] = useState<BankSummary[]>([]);
  const [selectedBankId, setSelectedBankId] = useState<string>("");
  const [filters, setFilters] = useState<DashboardFilters>({});
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventDetail | null>(null);
  const [simulating, setSimulating] = useState(false);
  const [liveStreaming, setLiveStreaming] = useState(false);
  const [lastStreamed, setLastStreamed] = useState<SecurityEventDetail | null>(null);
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

  const loadDashboard = useCallback(() => {
    if (!selectedBankId) return;
    setLoading(true);
    setError(null);
    banksApi
      .dashboard(selectedBankId, filters)
      .then(setMetrics)
      .catch(() => setError("Unable to load dashboard metrics."))
      .finally(() => setLoading(false));
  }, [selectedBankId, filters]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    if (!liveStreaming || !selectedBankId) return;
    const timer = window.setInterval(() => {
      eventsApi
        .streamTick(selectedBankId)
        .then((ev) => {
          setLastStreamed(ev);
          loadDashboard();
        })
        .catch(() => setLiveStreaming(false));
    }, 3500);
    return () => window.clearInterval(timer);
  }, [liveStreaming, selectedBankId, loadDashboard]);

  const handleSimulateEvent = async () => {
    if (!selectedBankId) return;
    setSimulating(true);
    try {
      await eventsApi.simulate({
        bank_id: selectedBankId,
        event_type: "phishing",
        account_id: `${metrics?.bank.code.slice(-1) || "A"}-9042`,
        ip_address: "203.0.113.45",
        suspicious: true,
      });
      loadDashboard();
    } catch {
      setError("Could not trigger simulated event (Analyst/Admin role required).");
    } finally {
      setSimulating(false);
    }
  };

  if (loading && !metrics) {
    return <div className="text-sm text-slate-400">Loading bank-scoped telemetry...</div>;
  }

  if (error) {
    return <div className="p-4 rounded-lg bg-red-500/15 border border-red-500/30 text-sm text-red-300">{error}</div>;
  }

  if (!metrics) {
    return <div className="text-sm text-slate-400">No bank telemetry available.</div>;
  }

  const canSimulate = user?.role === "security_analyst" || user?.role === "bank_admin" || user?.role === "platform_admin";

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

        <div className="flex flex-wrap items-center gap-2.5">
          {banks.length > 1 && (
            <select
              value={selectedBankId}
              onChange={(e) => setSelectedBankId(e.target.value)}
              className="px-3 py-2 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
            >
              {banks.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name}
                </option>
              ))}
            </select>
          )}

          <select
            value={filters.category || ""}
            onChange={(e) => setFilters((f) => ({ ...f, category: e.target.value || undefined }))}
            className="px-3 py-2 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          >
            <option value="">All Categories</option>
            <option value="phishing">Phishing</option>
            <option value="transaction">Transaction</option>
            <option value="network">Network / API</option>
            <option value="auth">Authentication</option>
          </select>

          <select
            value={filters.severity || ""}
            onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value || undefined }))}
            className="px-3 py-2 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            value={filters.incident_status || ""}
            onChange={(e) => setFilters((f) => ({ ...f, incident_status: e.target.value || undefined }))}
            className="px-3 py-2 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          >
            <option value="">All Incident Status</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
          </select>

          {canSimulate && (
            <>
              <button
                type="button"
                onClick={() => setLiveStreaming((prev) => !prev)}
                className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg font-semibold text-xs transition-colors border ${
                  liveStreaming
                    ? "bg-emerald-500/20 border-emerald-500/50 text-emerald-300"
                    : "bg-[#111827] hover:bg-slate-800 border-slate-700 text-slate-200"
                }`}
              >
                {liveStreaming ? <Pause className="w-3.5 h-3.5" /> : <Radio className="w-3.5 h-3.5 text-emerald-400" />}
                {liveStreaming ? "Stop Live Stream" : "Start Live Dataset Stream"}
              </button>

              <button
                type="button"
                onClick={handleSimulateEvent}
                disabled={simulating}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                {simulating ? "Simulating..." : "Simulate Single Event"}
              </button>
            </>
          )}
        </div>
      </div>

      {(liveStreaming || lastStreamed) && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 text-emerald-300 font-medium">
            <Radio className="w-4 h-4" />
            <span>
              {liveStreaming ? "LIVE DATASET STREAM ACTIVE (scoring real dataset samples every 3.5s)" : "Last Live Streamed Sample"}
            </span>
          </div>
          {lastStreamed && (
            <div className="mono text-slate-200">
              [{lastStreamed.event_type.toUpperCase()}] {lastStreamed.model_name} → {lastStreamed.prediction?.toUpperCase()} (Risk {lastStreamed.risk_score}/100)
            </div>
          )}
        </div>
      )}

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
            <div className="h-56 flex items-center justify-center text-xs text-slate-500">No events match active filters.</div>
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
            <div className="h-56 flex items-center justify-center text-xs text-slate-500">No incidents match active filters.</div>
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
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-200">Recent Bank Security Events</h2>
            <span className="text-[11px] text-slate-400">Click any row to inspect raw telemetry</span>
          </div>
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
                  <tr
                    key={ev.id}
                    onClick={() => eventsApi.detail(ev.id).then(setSelectedEvent).catch(() => {})}
                    className="cursor-pointer hover:bg-slate-800/40 transition-colors"
                  >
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

      {selectedEvent && (
        <div className="p-5 rounded-xl bg-[#111827] border border-sky-500/40 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-sky-300">
              Event Telemetry Detail — <span className="mono">{selectedEvent.id}</span>
            </h3>
            <button
              onClick={() => setSelectedEvent(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Close
            </button>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div><span className="text-slate-400">Category:</span> <span className="uppercase">{selectedEvent.event_type}</span></div>
            <div><span className="text-slate-400">Account:</span> <span className="mono">{selectedEvent.account_id || "—"}</span></div>
            <div><span className="text-slate-400">IP:</span> <span className="mono">{selectedEvent.ip_address || "—"}</span></div>
            <div><span className="text-slate-400">Model:</span> <span className="mono">{selectedEvent.model_name || "—"}</span></div>
          </div>
          <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs mono text-slate-300 overflow-x-auto">
            {JSON.stringify(selectedEvent.raw_features, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
