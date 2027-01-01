import React, { useCallback, useEffect, useState } from "react";
import { Check, Code2, GlobeLock, Radar, Send, ShieldCheck, Sparkles } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { incidentsApi, intelligenceApi } from "../services/api";
import type {
  IncidentSummary,
  MatchResultItem,
  ReceivedIntelligenceItem,
  ThreatIndicatorItem,
} from "../types/api";

export const ThreatIntelligencePage: React.FC = () => {
  const { user } = useAuth();
  const [localIndicators, setLocalIndicators] = useState<ThreatIndicatorItem[]>([]);
  const [received, setReceived] = useState<ReceivedIntelligenceItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState("");
  const [matchResults, setMatchResults] = useState<MatchResultItem[]>([]);
  const [stixPreview, setStixPreview] = useState<Record<string, unknown> | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [form, setForm] = useState({
    indicator_type: "ip",
    value: "203.0.113.45",
    threat_category: "api_abuse",
    confidence: 90,
  });

  const loadAll = useCallback(() => {
    intelligenceApi.listLocal().then(setLocalIndicators).catch(() => {});
    intelligenceApi.listReceived().then(setReceived).catch(() => {});
    incidentsApi.list({ limit: 20 }).then((incs) => {
      setIncidents(incs);
      if (incs.length > 0 && !selectedIncidentId) setSelectedIncidentId(incs[0].id);
    });
  }, [selectedIncidentId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const isAdmin = user?.role === "bank_admin" || user?.role === "platform_admin";
  const canProposeOrMatch =
    user?.role === "security_analyst" ||
    user?.role === "bank_admin" ||
    user?.role === "platform_admin";

  const handlePropose = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const created = await intelligenceApi.propose(form);
    setFeedback(`Proposed ${created.indicator_type.toUpperCase()} indicator '${created.value}' (awaiting Bank Admin approval).`);
    loadAll();
  };

  const handleExtractFromIncident = async () => {
    if (!selectedIncidentId) return;
    setFeedback(null);
    const items = await intelligenceApi.extractFromIncident(selectedIncidentId);
    setFeedback(`Extracted ${items.length} sanitized IOC(s) (PII stripped) from incident.`);
    loadAll();
  };

  const handleApprove = async (id: string) => {
    await intelligenceApi.approve(id);
    setFeedback("Indicator approved by Bank Administrator. Ready to anchor & share.");
    loadAll();
  };

  const handleShare = async (id: string) => {
    const res = await intelligenceApi.share(id);
    setFeedback(
      `Anchored STIX 2.1 hash (${res.canonical_hash.slice(0, 14)}...) on blockchain (Block #${res.block_number}) and distributed to ${res.shared_with_count} peer bank(s).`
    );
    loadAll();
  };

  const handleMatchAll = async () => {
    const res = await intelligenceApi.matchLocal();
    setMatchResults(res.results);
    const totalMatches = res.results.reduce((acc, r) => acc + r.local_match_count, 0);
    setFeedback(`Checked ${res.checked_count} shared STIX indicator(s) against local bank logs -> ${totalMatches} local match(es) found.`);
    loadAll();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Collaborative Threat Intelligence (STIX 2.1)</h1>
        <p className="text-sm text-slate-400">
          Privacy-preserving multi-bank indicator exchange with blockchain provenance and local telemetry matching.
        </p>
      </div>

      <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 flex flex-wrap items-center gap-2 text-xs">
        <span className="px-2.5 py-1 rounded bg-sky-500/15 border border-sky-500/30 text-sky-300 font-medium">
          1. Analyst Proposes IOC
        </span>
        <span className="text-slate-500">→</span>
        <span className="px-2.5 py-1 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 font-medium">
          2. Bank Admin Approves
        </span>
        <span className="text-slate-500">→</span>
        <span className="px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-medium">
          3. Blockchain Anchors STIX 2.1 Hash & Shares
        </span>
        <span className="text-slate-500">→</span>
        <span className="px-2.5 py-1 rounded bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 font-medium">
          4. Peer Banks Verify & Match Locally
        </span>
      </div>

      {feedback && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
          {feedback}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Send className="w-4 h-4 text-sky-400" />
            <span>Outbound Bank Indicators (Propose → Approve → Share)</span>
          </div>

          {canProposeOrMatch && (
            <div className="space-y-3">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 flex flex-wrap items-center gap-2 text-xs">
                <select
                  value={selectedIncidentId}
                  onChange={(e) => setSelectedIncidentId(e.target.value)}
                  className="flex-1 min-w-[180px] px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-200"
                >
                  {incidents.map((inc) => (
                    <option key={inc.id} value={inc.id}>
                      {inc.title}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={!selectedIncidentId}
                  onClick={handleExtractFromIncident}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/40 text-sky-300 font-medium"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  Extract IOCs from Incident
                </button>
              </div>

              <form onSubmit={handlePropose} className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                <select
                  value={form.indicator_type}
                  onChange={(e) => setForm({ ...form, indicator_type: e.target.value })}
                  className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200"
                >
                  <option value="ip">IP Address</option>
                  <option value="url">Malicious URL</option>
                  <option value="domain">Domain</option>
                  <option value="hash">File SHA-256</option>
                </select>
                <input
                  required
                  value={form.value}
                  onChange={(e) => setForm({ ...form, value: e.target.value })}
                  placeholder="203.0.113.45"
                  className="sm:col-span-2 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 mono text-slate-200"
                />
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold"
                >
                  Propose IOC
                </button>
              </form>
            </div>
          )}

          <div className="space-y-2 max-h-80 overflow-y-auto">
            {localIndicators.length === 0 ? (
              <div className="text-xs text-slate-500">No outbound threat indicators proposed yet.</div>
            ) : (
              localIndicators.map((ind) => (
                <div key={ind.id} className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 text-sky-300 uppercase text-[10px]">
                        {ind.indicator_type}
                      </span>
                      <span className="mono font-semibold text-white">{ind.value}</span>
                    </div>
                    <StatusBadge value={ind.status} />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span>
                      Category: {ind.threat_category} • Confidence: {ind.confidence}%
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setStixPreview(ind.stix_payload)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                      >
                        <Code2 className="w-3 h-3" />
                        STIX JSON
                      </button>
                      {isAdmin && ind.status === "proposed" && (
                        <button
                          type="button"
                          onClick={() => handleApprove(ind.id)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-300"
                        >
                          <Check className="w-3 h-3" />
                          Approve
                        </button>
                      )}
                      {isAdmin && (ind.status === "approved" || ind.status === "shared") && (
                        <button
                          type="button"
                          onClick={() => handleShare(ind.id)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300"
                        >
                          <GlobeLock className="w-3 h-3" />
                          {ind.status === "shared" ? "Re-Share" : "Anchor & Share"}
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <Radar className="w-4 h-4 text-emerald-400" />
              <span>Incoming Cross-Bank Intelligence & Local Match</span>
            </div>
            {canProposeOrMatch && user?.bank_id && (
              <button
                type="button"
                onClick={handleMatchAll}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Run Local Telemetry Match
              </button>
            )}
          </div>

          <div className="space-y-2 max-h-80 overflow-y-auto">
            {received.length === 0 ? (
              <div className="text-xs text-slate-500">
                No shared intelligence received by this bank yet. Share an indicator from Bank A to test Bank B & Bank C matching.
              </div>
            ) : (
              received.map((item) => (
                <div key={item.shared_id} className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 mono text-[10px]">
                        From {item.source_bank_code}
                      </span>
                      <span className="mono font-semibold text-white">{item.value}</span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        item.integrity_verified
                          ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                          : "bg-red-500/15 text-red-300 border border-red-500/30"
                      }`}
                    >
                      {item.verification_label}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span>
                      Confidence: {item.confidence}% • Local Matches:{" "}
                      <strong className={item.local_match_count > 0 ? "text-red-400" : "text-emerald-400"}>
                        {item.local_match_count}
                      </strong>
                    </span>
                    <button
                      type="button"
                      onClick={() => setStixPreview(item.stix_payload)}
                      className="text-sky-400 hover:underline"
                    >
                      View STIX 2.1
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>

          {matchResults.length > 0 && (
            <div className="pt-3 border-t border-slate-800 space-y-2 text-xs">
              <div className="font-semibold text-slate-200">Latest Local Match Scan Results</div>
              {matchResults.map((mr) => (
                <div
                  key={mr.shared_id}
                  className={`p-3 rounded-lg border ${
                    mr.local_match_count > 0
                      ? "bg-red-500/10 border-red-500/30"
                      : "bg-emerald-500/10 border-emerald-500/30"
                  }`}
                >
                  <div className="flex items-center justify-between font-semibold">
                    <span className="mono text-white">{mr.value}</span>
                    <span className={mr.local_match_count > 0 ? "text-red-300" : "text-emerald-300"}>
                      {mr.status} ({mr.local_match_count})
                    </span>
                  </div>
                  {mr.matched_events.map((ev) => (
                    <div key={ev.event_id} className="mt-1 mono text-[11px] text-slate-300">
                      Matched local {ev.event_type.toUpperCase()} event ({ev.source}) at{" "}
                      {new Date(ev.occurred_at).toLocaleString()}
                    </div>
                  ))}
                  <div className="mt-1 text-[11px] text-slate-400">{mr.epistemic_note}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {stixPreview && (
        <div className="p-5 rounded-xl bg-[#111827] border border-sky-500/40 space-y-2">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-sky-300">STIX 2.1 Canonical Payload (Zero Customer PII)</h2>
            <button onClick={() => setStixPreview(null)} className="text-xs text-slate-400 hover:text-white">
              Close
            </button>
          </div>
          <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs mono text-slate-300 overflow-x-auto">
            {JSON.stringify(stixPreview, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
