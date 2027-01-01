import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { AlertCircle, ShieldCheck } from "lucide-react";
import { useAuth } from "../context/AuthContext";

const DEMO_ACCOUNTS = [
  { label: "Bank A — Security Analyst", email: "analyst@banka.sim" },
  { label: "Bank A — Bank Admin", email: "admin@banka.sim" },
  { label: "Bank A — Auditor", email: "auditor@banka.sim" },
  { label: "Bank B — Security Analyst", email: "analyst@bankb.sim" },
  { label: "Bank C — Security Analyst", email: "analyst@bankc.sim" },
  { label: "Platform — Coordinator", email: "platform@cybershield.sim" },
];

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("analyst@banka.sim");
  const [password, setPassword] = useState("DemoPassword123!");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(email, password);
      navigate("/");
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Authentication failed. Verify backend is running.";
      setError(msg);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#090d16] px-4 py-10">
      <div className="w-full max-w-md bg-[#111827] border border-slate-800 rounded-xl p-7 shadow-2xl space-y-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-400">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-xl font-semibold text-white">CyberShield X</h1>
            <p className="text-xs text-slate-400">Multi-Bank Collaborative SOC Platform</p>
          </div>
        </div>

        <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/25 text-xs text-amber-300">
          Academic Prototype: Uses simulated banking tenants (Bank A, Bank B, Bank C). Never connect real customer credentials.
        </div>

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-lg bg-red-500/15 border border-red-500/30 text-xs text-red-300">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-sky-500"
              placeholder="analyst@banka.sim"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-sky-500"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition-colors"
          >
            {submitting ? "Signing in..." : "Sign In to SOC"}
          </button>
        </form>

        <div className="pt-4 border-t border-slate-800 space-y-2">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
            Quick-Fill Simulated Accounts
          </div>
          <div className="grid grid-cols-1 gap-1.5">
            {DEMO_ACCOUNTS.map((acc) => (
              <button
                key={acc.email}
                type="button"
                onClick={() => {
                  setEmail(acc.email);
                  setPassword("DemoPassword123!");
                }}
                className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 transition-colors"
              >
                <span>{acc.label}</span>
                <span className="mono text-sky-400">{acc.email}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
