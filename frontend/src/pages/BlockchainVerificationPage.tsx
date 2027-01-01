import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, FileWarning, Link2, ShieldCheck, Upload } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { aiApi, blockchainApi } from "../services/api";
import type {
  BlockchainNetworkStatus,
  BlockchainRecordItem,
  BlockchainVerificationResult,
  InvestigationReportSummary,
} from "../types/api";

export const BlockchainVerificationPage: React.FC = () => {
  const { user } = useAuth();
  const [netStatus, setNetStatus] = useState<BlockchainNetworkStatus | null>(null);
  const [reports, setReports] = useState<InvestigationReportSummary[]>([]);
  const [records, setRecords] = useState<BlockchainRecordItem[]>([]);
  const [selectedReportId, setSelectedReportId] = useState("");
  const [selectedRecordId, setSelectedRecordId] = useState("");
  const [tamperText, setTamperText] = useState("");
  const [verification, setVerification] = useState<BlockchainVerificationResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(() => {
    blockchainApi.status().then(setNetStatus).catch(() => {});
    aiApi.listReports().then((reps) => {
      setReports(reps);
      if (reps.length > 0 && !selectedReportId) setSelectedReportId(reps[0].id);
    });
    blockchainApi.records().then((recs) => {
      setRecords(recs);
      if (recs.length > 0 && !selectedRecordId) setSelectedRecordId(recs[0].id);
    });
  }, [selectedReportId, selectedRecordId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    const rec = records.find((r) => r.id === selectedRecordId);
    if (!rec || rec.record_type !== "evidence_report") return;
    aiApi
      .getReport(rec.reference_id)
      .then((rep) => setTamperText(rep.content))
      .catch(() => {});
  }, [selectedRecordId, records]);

  const canAnchor =
    user?.role === "security_analyst" ||
    user?.role === "bank_admin" ||
    user?.role === "platform_admin";

  const handleAnchorReport = async () => {
    if (!selectedReportId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await blockchainApi.register("evidence_report", selectedReportId);
      setSelectedRecordId(res.record.id);
      loadData();
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(msg || "Failed to anchor report on blockchain.");
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyStored = async () => {
    if (!selectedRecordId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await blockchainApi.verify(selectedRecordId);
      setVerification(res);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyEditedText = async () => {
    if (!selectedRecordId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await blockchainApi.verify(selectedRecordId, tamperText);
      setVerification(res);
    } finally {
      setBusy(false);
    }
  };

  const handleUploadVerify = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || !selectedRecordId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await blockchainApi.verifyFile(selectedRecordId, file);
      setVerification(res);
    } finally {
      setBusy(false);
      e.target.value = "";
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Blockchain Evidence Integrity</h1>
        <p className="text-sm text-slate-400">
          Tamper-evident SHA-256 anchoring and verification via <span className="mono text-sky-300">CyberShieldRegistry.sol</span> (no PII or raw logs stored on-chain).
        </p>
      </div>

      {netStatus && (
        <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          <div>
            <div className="text-slate-400">EVM Network Mode</div>
            <div className="font-semibold text-emerald-400 mono">{netStatus.evm_mode}</div>
          </div>
          <div>
            <div className="text-slate-400">Registry Contract</div>
            <div className="mono text-sky-300 truncate">{netStatus.contract_address}</div>
          </div>
          <div>
            <div className="text-slate-400">Chain ID / Latest Block</div>
            <div className="mono text-white font-semibold">
              {netStatus.chain_id} / Block #{netStatus.latest_block}
            </div>
          </div>
          <div>
            <div className="text-slate-400">Registered Banks</div>
            <div className="mono text-slate-300">
              {Object.keys(netStatus.registered_bank_wallets).join(", ")}
            </div>
          </div>
        </div>
      )}

      {error && <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/30 text-xs text-red-300">{error}</div>}

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Link2 className="w-4 h-4 text-sky-400" />
            <span>Step 1: Anchor Investigation Report Hash On-Chain</span>
          </div>

          {reports.length === 0 ? (
            <div className="text-xs text-slate-500">
              No investigation reports found yet. Generate one in the AI Assistant first.
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <select
                value={selectedReportId}
                onChange={(e) => setSelectedReportId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200"
              >
                {reports.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.title} ({r.report_hash.slice(0, 12)}...)
                  </option>
                ))}
              </select>

              {canAnchor ? (
                <button
                  type="button"
                  disabled={busy || !selectedReportId}
                  onClick={handleAnchorReport}
                  className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold"
                >
                  Anchor SHA-256 Digest on Blockchain
                </button>
              ) : (
                <div className="text-amber-300">Auditors have read & verify access; Analysts/Admins anchor records.</div>
              )}
            </div>
          )}

          <div className="pt-3 border-t border-slate-800 space-y-2">
            <h3 className="text-xs font-semibold text-slate-300">Anchored Records Ledger</h3>
            {records.length === 0 ? (
              <div className="text-xs text-slate-500">No records anchored yet.</div>
            ) : (
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {records.map((rec) => (
                  <button
                    key={rec.id}
                    type="button"
                    onClick={() => setSelectedRecordId(rec.id)}
                    className={`w-full text-left p-3 rounded-lg border text-xs space-y-1 transition-colors ${
                      selectedRecordId === rec.id
                        ? "bg-sky-500/10 border-sky-500/40"
                        : "bg-slate-900 border-slate-800 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-200 uppercase">{rec.record_type}</span>
                      <StatusBadge value={rec.status} />
                    </div>
                    <div className="mono text-[11px] text-slate-400 truncate">SHA-256: {rec.record_hash}</div>
                    <div className="mono text-[11px] text-sky-400 truncate">
                      Tx: {rec.transaction_hash} (Block #{rec.block_number ?? "—"})
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Step 2: Integrity Verification & Live Tamper Simulation</span>
          </div>

          <div className="flex flex-wrap gap-2 text-xs">
            <button
              type="button"
              disabled={busy || !selectedRecordId}
              onClick={handleVerifyStored}
              className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-semibold"
            >
              Verify Stored Off-Chain File
            </button>

            <label className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              <span>Upload File to Verify</span>
              <input type="file" onChange={handleUploadVerify} className="hidden" />
            </label>
          </div>

          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-300 font-medium">
                Interactive Tamper Test (Edit 1 character below to prove mismatch detection):
              </span>
              <button
                type="button"
                disabled={busy || !selectedRecordId || !tamperText}
                onClick={handleVerifyEditedText}
                className="px-3 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-300 font-medium"
              >
                Verify Text Below
              </button>
            </div>
            <textarea
              rows={7}
              value={tamperText}
              onChange={(e) => setTamperText(e.target.value)}
              placeholder="Select an anchored evidence report to test tamper detection..."
              className="w-full p-3 rounded-lg bg-slate-950 border border-slate-800 mono text-[11px] text-slate-300"
            />
          </div>

          {verification && (
            <div
              className={`p-4 rounded-xl border space-y-2 text-xs ${
                verification.matches
                  ? "bg-emerald-500/10 border-emerald-500/40"
                  : "bg-red-500/15 border-red-500/40"
              }`}
            >
              <div className="flex items-center gap-2 font-bold text-sm">
                {verification.matches ? (
                  <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                ) : (
                  <FileWarning className="w-5 h-5 text-red-400" />
                )}
                <span className={verification.matches ? "text-emerald-300" : "text-red-300"}>
                  {verification.verdict} (On-Chain Version #{verification.version})
                </span>
              </div>
              <div className="mono text-[11px] text-slate-300 break-all">
                On-Chain SHA-256: {verification.onchain_hash}
              </div>
              <div className="mono text-[11px] text-slate-300 break-all">
                Calculated SHA-256: {verification.candidate_hash}
              </div>
              <div className="text-[11px] text-slate-400">{verification.epistemic_note}</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
