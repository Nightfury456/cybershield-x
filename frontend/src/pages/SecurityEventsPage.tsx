import React, { useEffect, useState } from "react";
import { Search } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { eventsApi } from "../services/api";
import type { SecurityEventDetail, SecurityEventSummary } from "../types/api";

export const SecurityEventsPage: React.FC = () => {
  const [events, setEvents] = useState<SecurityEventSummary[]>([]);
  const [selected, setSelected] = useState<SecurityEventDetail | null>(null);
  const [eventType, setEventType] = useState("");
  const [riskLevel, setRiskLevel] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    eventsApi
      .list({
        event_type: eventType || undefined,
        risk_level: riskLevel || undefined,
        search: search || undefined,
        limit: 100,
      })
      .then(setEvents)
      .finally(() => setLoading(false));
  }, [eventType, riskLevel, search]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Security Events Explorer</h1>
          <p className="text-sm text-slate-400">
            Bank-isolated simulated telemetry across email, auth, API/network, and transaction layers.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search account, IP, URL..."
              className="pl-8 pr-3 py-1.5 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
            />
          </div>
          <select
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          >
            <option value="">All Types</option>
            <option value="phishing">Phishing</option>
            <option value="transaction">Transaction</option>
            <option value="network">Network</option>
            <option value="auth">Auth</option>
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
          <div className="text-xs text-slate-400">Loading security events...</div>
        ) : events.length === 0 ? (
          <div className="text-xs text-slate-500">No events match your filters.</div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2.5 font-medium">Timestamp</th>
                <th className="pb-2.5 font-medium">Type</th>
                <th className="pb-2.5 font-medium">Source</th>
                <th className="pb-2.5 font-medium">Account</th>
                <th className="pb-2.5 font-medium">IP Address</th>
                <th className="pb-2.5 font-medium">Prediction</th>
                <th className="pb-2.5 font-medium">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {events.map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => eventsApi.detail(ev.id).then(setSelected).catch(() => {})}
                  className="cursor-pointer hover:bg-slate-800/40 transition-colors"
                >
                  <td className="py-2.5 mono text-slate-400">{new Date(ev.occurred_at).toLocaleString()}</td>
                  <td className="py-2.5 font-medium uppercase text-slate-200">{ev.event_type}</td>
                  <td className="py-2.5 text-slate-400">{ev.source}</td>
                  <td className="py-2.5 mono text-slate-300">{ev.account_id || "—"}</td>
                  <td className="py-2.5 mono text-slate-300">{ev.ip_address || "—"}</td>
                  <td className="py-2.5 uppercase text-slate-300">{ev.prediction || "—"}</td>
                  <td className="py-2.5">
                    <StatusBadge value={ev.risk_level} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="p-5 rounded-xl bg-[#111827] border border-sky-500/40 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-sky-300">
              Event Inspection — <span className="mono">{selected.id}</span>
            </h2>
            <button onClick={() => setSelected(null)} className="text-xs text-slate-400 hover:text-white">
              Close
            </button>
          </div>
          <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs mono text-slate-300 overflow-x-auto">
            {JSON.stringify(selected, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
