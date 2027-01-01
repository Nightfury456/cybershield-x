import React, { useEffect, useState } from "react";
import { transactionsApi } from "../services/api";
import type { TransactionItem } from "../types/api";

export const TransactionsPage: React.FC = () => {
  const [items, setItems] = useState<TransactionItem[]>([]);
  const [txType, setTxType] = useState("");
  const [accountId, setAccountId] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Transaction Monitoring</h1>
          <p className="text-sm text-slate-400">
            Bank-isolated simulated financial transactions (ML anomaly scoring integrates in Milestone 4).
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <input
            value={accountId}
            onChange={(e) => setAccountId(e.target.value)}
            placeholder="Filter account ID..."
            className="px-3 py-1.5 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          />
          <select
            value={txType}
            onChange={(e) => setTxType(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200"
          >
            <option value="">All Channels</option>
            <option value="UPI">UPI</option>
            <option value="IMPS">IMPS</option>
            <option value="RTGS">RTGS</option>
            <option value="NEFT">NEFT</option>
          </select>
        </div>
      </div>

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 overflow-x-auto">
        {loading ? (
          <div className="text-xs text-slate-400">Loading simulated transactions...</div>
        ) : items.length === 0 ? (
          <div className="text-xs text-slate-500">No transactions match filters.</div>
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
                <th className="pb-2.5 font-medium">Device</th>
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
                  <td className="py-2.5 mono text-slate-400">{tx.device_id || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
