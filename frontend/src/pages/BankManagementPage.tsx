import React, { useEffect, useState } from "react";
import { Building2, Users } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { banksApi } from "../services/api";
import type { BankSummary, UserProfile } from "../types/api";

export const BankManagementPage: React.FC = () => {
  const { user } = useAuth();
  const [banks, setBanks] = useState<BankSummary[]>([]);
  const [bankUsers, setBankUsers] = useState<UserProfile[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    banksApi
      .list()
      .then((list) => {
        setBanks(list);
        const targetId = user?.bank_id || list[0]?.id;
        if (targetId && (user?.role === "bank_admin" || user?.role === "platform_admin")) {
          banksApi
            .users(targetId)
            .then(setBankUsers)
            .catch(() => {});
        }
      })
      .catch(() => setError("Failed to fetch simulated bank tenants."));
  }, [user]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Bank Management</h1>
        <p className="text-sm text-slate-400">
          Simulated multi-tenant bank registry and backend-enforced user roles.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/15 text-red-300 text-xs">{error}</div>}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {banks.map((b) => (
          <div key={b.id} className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sky-400 font-medium text-sm">
                <Building2 className="w-4 h-4" />
                <span>{b.code}</span>
              </div>
              <StatusBadge value={b.status} />
            </div>
            <div className="text-base font-semibold text-white">{b.name}</div>
            <div className="text-xs text-slate-400">{b.description}</div>
            <div className="pt-2 border-t border-slate-800 text-[11px] mono text-slate-400 truncate">
              Wallet: {b.wallet_address}
            </div>
          </div>
        ))}
      </div>

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Users className="w-4 h-4 text-sky-400" />
          <span>Bank Users (Admin / Platform Coordinator Scope)</span>
        </div>

        {bankUsers.length === 0 ? (
          <div className="text-xs text-slate-400">
            User directory is restricted to <span className="text-slate-200">Bank Administrator</span> and{" "}
            <span className="text-slate-200">Platform Admin</span> roles.
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2 font-medium">Name</th>
                <th className="pb-2 font-medium">Email</th>
                <th className="pb-2 font-medium">Role</th>
                <th className="pb-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {bankUsers.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 text-slate-200">{u.full_name}</td>
                  <td className="py-2.5 mono text-slate-300">{u.email}</td>
                  <td className="py-2.5 uppercase text-sky-300">{u.role}</td>
                  <td className="py-2.5">
                    <StatusBadge value={u.is_active ? "active" : "inactive"} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
