import React from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  Bot,
  Building2,
  ClipboardList,
  GlobeLock,
  LayoutDashboard,
  Link2,
  LogOut,
  MailWarning,
  Network,
  Settings,
  ShieldAlert,
  ShieldCheck,
  WalletCards,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

interface NavItem {
  to: string;
  label: string;
  icon: React.FC<{ className?: string }>;
  milestoneTag?: string;
}

const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "Overview Dashboard", icon: LayoutDashboard },
  { to: "/banks", label: "Bank Management", icon: Building2 },
  { to: "/events", label: "Security Events", icon: Activity },
  { to: "/detection", label: "Threat Detection", icon: ShieldAlert, milestoneTag: "M3" },
  { to: "/phishing", label: "Phishing Analysis", icon: MailWarning, milestoneTag: "M3" },
  { to: "/transactions", label: "Transaction Monitoring", icon: WalletCards },
  { to: "/network", label: "Network Monitoring", icon: Network, milestoneTag: "M4" },
  { to: "/incidents", label: "Security Incidents", icon: Activity, milestoneTag: "M5" },
  { to: "/assistant", label: "AI Assistant (RAG)", icon: Bot, milestoneTag: "M6" },
  { to: "/intelligence", label: "Threat Intel Sharing", icon: GlobeLock, milestoneTag: "M8" },
  { to: "/blockchain", label: "Blockchain Verification", icon: Link2, milestoneTag: "M7" },
  { to: "/audit", label: "Audit Trail", icon: ClipboardList },
  { to: "/settings", label: "System Settings", icon: Settings, milestoneTag: "M9" },
];

export const SocLayout: React.FC = () => {
  const { user, logout } = useAuth();

  return (
    <div className="min-h-screen flex bg-[#090d16] text-slate-100">
      <aside className="w-64 shrink-0 border-r border-slate-800 bg-[#0d1320] flex flex-col">
        <div className="px-5 py-5 border-b border-slate-800 flex items-center gap-3">
          <div className="p-2 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="font-semibold tracking-tight text-white">CyberShield X</div>
            <div className="text-[11px] text-slate-400 uppercase tracking-wider">Multi-Bank SOC</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  `flex items-center justify-between px-3 py-2 rounded-lg text-sm transition-colors ${
                    isActive
                      ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                      : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
                  }`
                }
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {item.milestoneTag && (
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                    {item.milestoneTag}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 space-y-3">
          <div className="text-xs">
            <div className="text-slate-200 font-medium truncate">{user?.full_name}</div>
            <div className="text-slate-400 truncate">{user?.email}</div>
            <div className="mt-1 inline-block px-2 py-0.5 rounded bg-slate-800 text-sky-300 text-[11px] uppercase">
              {user?.role.replace("_", " ")}
            </div>
          </div>
          <button
            onClick={logout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-800 bg-[#0d1320]/80 px-6 flex items-center justify-between">
          <div className="flex items-center gap-3 text-sm">
            <span className="px-2.5 py-1 rounded-md bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-medium">
              SIMULATED ENVIRONMENT
            </span>
            <span className="text-slate-300 font-medium">
              {user?.bank ? user.bank.name : "Platform Coordinator View"}
            </span>
          </div>
          <div className="text-xs text-slate-400 mono">
            {user?.bank ? `Tenant: ${user.bank.code}` : "Scope: All Simulated Banks"}
          </div>
        </header>

        <main className="flex-1 p-6 overflow-y-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
