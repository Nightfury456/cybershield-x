import React, { useEffect, useState } from "react";
import { auditApi } from "../services/api";
import type { AuditLogItem } from "../types/api";

export const AuditTrailPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    auditApi
      .list()
      .then(setLogs)
      .catch((err) => {
        const detail = err?.response?.data?.detail;
        setError(detail || "Unable to fetch audit trail.");
      });
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Audit Trail</h1>
        <p className="text-sm text-slate-400">
          Security actions recorded for Bank Administrators, Auditors, and Platform Coordinators.
        </p>
      </div>

      {error ? (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-300">
          {error}
        </div>
      ) : (
        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2.5 font-medium">Timestamp</th>
                <th className="pb-2.5 font-medium">Action</th>
                <th className="pb-2.5 font-medium">Resource</th>
                <th className="pb-2.5 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {logs.map((item) => (
                <tr key={item.id}>
                  <td className="py-2.5 mono text-slate-400">
                    {new Date(item.created_at).toLocaleString()}
                  </td>
                  <td className="py-2.5 font-medium text-sky-300 mono">{item.action}</td>
                  <td className="py-2.5 text-slate-300">{item.resource_type || "—"}</td>
                  <td className="py-2.5 mono text-slate-400">{JSON.stringify(item.details)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
