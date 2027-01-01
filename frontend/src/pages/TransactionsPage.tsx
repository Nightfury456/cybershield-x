import React, { useCallback, useEffect, useState } from "react";
import { WalletCards } from "lucide-react";
import { ModelBenchmarkCard } from "../components/ModelBenchmarkCard";
import { StatusBadge } from "../components/StatusBadge";
import { detectionApi, transactionsApi } from "../services/api";
import type { ModelMetricsResponse, TransactionItem, TransactionPredictResponse } from "../types/api";

export const TransactionsPage: React.FC = () => {
  const [items, setItems] = useState<TransactionItem[]>([]);
  const [txType, setTxType] = useState("");
  const [accountId, setAccountId] = useState("");
  const [loading, setLoading] = useState(true);

  const [form, setForm] = useState({
    account_id: "A-1042",
    counterparty_account: "EXT-MULE-881",
    tx_type: "RTGS",
    amount: 485000,
    oldbalance_org: 495000,
    newbalance_orig: 10000,
    account_avg_amount: 22000,
    tx_velocity_1h: 7,
    beneficiary_is_new: true,
    hour_of_day: 2,
    persist: true,
  });
  const [analysis, setAnalysis] = useState<TransactionPredictResponse | null>(null);
  const [metrics, setMetrics] = useState<ModelMetricsResponse | null>(null);
  const [analyzing, setAnalyzing] = useState(false);

  const loadTransactions = useCallback(() => {
    setLoading(true);
    transactionsApi
      .list({
        tx_type: txType || undefined,
        account_id: accountId || undefined,
        limit: 100,
      })
      .then(setItems)
      .finally(() => setLoading(false));
  }, [txType, accountId]);

  useEffect(() => {
    loadTransactions();
  }, [loadTransactions]);

  useEffect(() => {
    detectionApi.transactionMetrics().then(setMetrics).catch(() => {});
  }, []);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setAnalyzing(true);
    try {
      const res = await detectionApi.analyzeTransaction(form);
      setAnalysis(res);
      if (form.persist) loadTransactions();
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Transaction Anomaly Monitoring</h1>
        <p className="text-sm text-slate-400">
          PaySim-compatible transaction anomaly detection (Isolation Forest + Random Forest / XGBoost).
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <form onSubmit={handleAnalyze} className="xl:col-span-2 p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <WalletCards className="w-4 h-4 text-sky-400" />
              <span>Analyze Financial Transaction</span>
            </h2>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() =>
                  setForm((f) => ({
                    ...f,
                    tx_type: "RTGS",
                    amount: 485000,
                    oldbalance_org: 495000,
                    newbalance_orig: 10000,
                    tx_velocity_1h: 7,
                    beneficiary_is_new: true,
                    hour_of_day: 2,
                  }))
                }
                className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300"
              >
                Suspicious Drain
              </button>
              <button
                type="button"
                onClick={() =>
                  setForm((f) => ({
                    ...f,
                    tx_type: "UPI",
                    amount: 3500,
                    oldbalance_org: 85000,
                    newbalance_orig: 81500,
                    tx_velocity_1h: 1,
                    beneficiary_is_new: false,
                    hour_of_day: 14,
                  }))
                }
                className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300"
              >
                Normal UPI
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Account ID</label>
              <input
                value={form.account_id}
                onChange={(e) => setForm({ ...form, account_id: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Channel</label>
              <select
                value={form.tx_type}
                onChange={(e) => setForm({ ...form, tx_type: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200"
              >
                <option value="RTGS">RTGS</option>
                <option value="IMPS">IMPS</option>
                <option value="NEFT">NEFT</option>
                <option value="UPI">UPI</option>
                <option value="TRANSFER">TRANSFER</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Amount (INR)</label>
              <input
                type="number"
                value={form.amount}
                onChange={(e) => setForm({ ...form, amount: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Sender Balance</label>
              <input
                type="number"
                value={form.oldbalance_org}
                onChange={(e) => setForm({ ...form, oldbalance_org: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">New Balance</label>
              <input
                type="number"
                value={form.newbalance_orig}
                onChange={(e) => setForm({ ...form, newbalance_orig: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">1h Velocity</label>
              <input
                type="number"
                value={form.tx_velocity_1h}
                onChange={(e) => setForm({ ...form, tx_velocity_1h: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Hour (0–23)</label>
              <input
                type="number"
                min={0}
                max={23}
                value={form.hour_of_day}
                onChange={(e) => setForm({ ...form, hour_of_day: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 mono text-slate-200"
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={form.beneficiary_is_new}
                  onChange={(e) => setForm({ ...form, beneficiary_is_new: e.target.checked })}
                />
                <span>New Beneficiary</span>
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
              <span>Save transaction & detection alert to bank workspace</span>
            </label>
            <button
              type="submit"
              disabled={analyzing}
              className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
            >
              {analyzing ? "Scoring..." : "Score Transaction"}
            </button>
          </div>
        </form>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Anomaly Assessment</h2>
          {!analysis ? (
            <div className="text-xs text-slate-500">Submit a transaction to compute anomaly & risk scores.</div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-lg font-bold uppercase text-white">{analysis.prediction}</span>
                <StatusBadge value={analysis.risk_level} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Risk Score</div>
                  <div className="text-lg font-bold mono text-white">{analysis.risk_score}/100</div>
                </div>
                <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">IF Anomaly</div>
                  <div className="text-lg font-bold mono text-white">{analysis.anomaly_score.toFixed(3)}</div>
                </div>
              </div>
              <div className="text-[11px] text-amber-300">{analysis.note}</div>
              <div className="space-y-1">
                <div className="text-slate-400 font-medium">Top Feature Drivers:</div>
                {Object.entries(analysis.top_contributions).map(([k, v]) => (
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

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4 overflow-x-auto">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-slate-200">Bank Transaction Ledger (Simulated)</h2>
          <div className="flex items-center gap-2.5">
            <input
              value={accountId}
              onChange={(e) => setAccountId(e.target.value)}
              placeholder="Filter account ID..."
              className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200"
            />
            <select
              value={txType}
              onChange={(e) => setTxType(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Channels</option>
              <option value="UPI">UPI</option>
              <option value="IMPS">IMPS</option>
              <option value="RTGS">RTGS</option>
              <option value="NEFT">NEFT</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="text-xs text-slate-400">Loading simulated transactions...</div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2.5 font-medium">Timestamp</th>
                <th className="pb-2.5 font-medium">Account</th>
                <th className="pb-2.5 font-medium">Counterparty</th>
                <th className="pb-2.5 font-medium">Channel</th>
                <th className="pb-2.5 font-medium">Amount (INR)</th>
                <th className="pb-2.5 font-medium">Location</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((tx) => (
                <tr key={tx.id}>
                  <td className="py-2.5 mono text-slate-400">{new Date(tx.occurred_at).toLocaleString()}</td>
                  <td className="py-2.5 mono text-slate-200">{tx.account_id}</td>
                  <td className="py-2.5 mono text-slate-300">{tx.counterparty_account}</td>
                  <td className="py-2.5 font-medium text-sky-300">{tx.tx_type}</td>
                  <td className={`py-2.5 mono font-semibold ${tx.amount >= 200000 ? "text-amber-400" : "text-slate-200"}`}>
                    ₹{tx.amount.toLocaleString("en-IN", { minimumFractionDigits: 2 })}
                  </td>
                  <td className="py-2.5 text-slate-400">{tx.location || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <ModelBenchmarkCard title="Transaction Anomaly Model Benchmark" metrics={metrics} />
    </div>
  );
};
