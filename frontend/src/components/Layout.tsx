import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import clsx from "clsx";
import { api } from "../lib/api";
import type { Health } from "../lib/types";
import AutoPdfWatcher from "./AutoPdfWatcher";
import { Icon } from "./ui";

const NAV = [
  {
    group: "Assess",
    items: [
      { to: "/", label: "Overview dashboard", icon: "dashboard", end: true },
      { to: "/scan/new", label: "New scan", icon: "radar", end: false },
      { to: "/scans", label: "Scan history", icon: "history", end: false },
      { to: "/live-monitor", label: "Live scan monitor", icon: "activity", end: false },
      { to: "/findings", label: "Vulnerability management", icon: "search", end: false },
    ],
  },
  {
    group: "Intelligence",
    items: [
      { to: "/attack-surface", label: "Attack surface", icon: "surface", end: false },
      { to: "/ai-analyst", label: "AI security analyst", icon: "brain", end: false },
      { to: "/remediation", label: "AI remediation", icon: "wrench", end: false },
    ],
  },
  {
    group: "Operations",
    items: [
      { to: "/monitoring", label: "Continuous monitoring", icon: "calendar", end: false },
      { to: "/reports", label: "Reports", icon: "report", end: false },
    ],
  },
  {
    group: "Configure",
    items: [
      { to: "/integrations", label: "Integrations", icon: "plug", end: false },
      { to: "/settings", label: "Settings & audit", icon: "settings", end: false },
    ],
  },
];

function titleFor(pathname: string): string {
  if (pathname === "/") return "Security overview";
  if (pathname.startsWith("/scan/new")) return "Start an authorised scan";
  if (pathname.startsWith("/scans/")) return "Scan detail";
  if (pathname.startsWith("/scans")) return "Scan history";
  if (pathname.startsWith("/live-monitor")) return "Live scan monitor";
  if (pathname.startsWith("/findings/")) return "Finding detail";
  if (pathname.startsWith("/findings")) return "Vulnerability management";
  if (pathname.startsWith("/attack-surface")) return "Attack surface intelligence";
  if (pathname.startsWith("/ai-analyst")) return "AI security analyst";
  if (pathname.startsWith("/remediation")) return "AI remediation assistant";
  if (pathname.startsWith("/monitoring")) return "Continuous monitoring";
  if (pathname.startsWith("/reports")) return "Reports";
  if (pathname.startsWith("/integrations")) return "Integrations";
  if (pathname.startsWith("/settings")) return "Settings and audit";
  return "SENTINELAI";
}

export default function Layout() {
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));
  const [health, setHealth] = useState<Health | null>(null);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const payload = await api.health();
        if (active) setHealth(payload);
      } catch {
        if (active) setHealth(null);
      }
    };
    load();
    const timer = window.setInterval(load, 60_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("scanner-theme", dark ? "dark" : "light");
    } catch {
      /* storage may be blocked */
    }
  }, [dark]);

  const aiAvailable = health?.ai.available ?? false;
  const zapAvailable = health?.zap.available ?? false;

  return (
    <div className="min-h-screen lg:flex">
      {sidebarOpen ? (
        <button
          type="button"
          aria-label="Close navigation"
          className="fixed inset-0 z-30 bg-slate-950/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      ) : null}

      <aside
        className={clsx(
          "fixed inset-y-0 left-0 z-40 flex w-72 flex-col border-r border-slate-200 bg-white transition-transform duration-200 dark:border-slate-800 dark:bg-ink-900 lg:static lg:translate-x-0",
          sidebarOpen ? "translate-x-0" : "-translate-x-full",
        )}
      >
        <div className="flex items-center gap-3 border-b border-slate-200 px-5 py-5 dark:border-slate-800">
          <div className="grid h-10 w-10 place-items-center rounded-xl bg-sky-600 text-white shadow-lg shadow-sky-600/20 dark:bg-sky-500 dark:text-slate-950">
            <Icon name="shield" className="h-6 w-6" />
          </div>
          <div className="min-w-0">
            <p className="truncate text-sm font-bold tracking-tight text-slate-900 dark:text-white">
              SENTINELAI
            </p>
            <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
              Universal LLM-assisted security
            </p>
          </div>
          <button
            type="button"
            className="btn-ghost ml-auto lg:hidden"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close menu"
          >
            <Icon name="close" />
          </button>
        </div>

        <nav className="flex-1 space-y-4 overflow-y-auto p-3" aria-label="Main navigation">
          {NAV.map((group) => (
            <div key={group.group}>
              <p className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-400 dark:text-slate-500">
                {group.group}
              </p>
              <div className="space-y-1">
                {group.items.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      clsx(
                        "flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition",
                        isActive
                          ? "bg-sky-50 text-sky-700 ring-1 ring-inset ring-sky-200 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/30"
                          : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70",
                      )
                    }
                  >
                    <Icon name={item.icon} className="h-5 w-5" />
                    {item.label}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        <div className="space-y-3 border-t border-slate-200 p-4 dark:border-slate-800">
          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 dark:text-slate-400">Local AI</span>
              <span
                className={clsx(
                  "inline-flex items-center gap-1.5 font-semibold",
                  aiAvailable
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-amber-600 dark:text-amber-400",
                )}
                title={health?.ai.detail ?? "Checking…"}
              >
                <span
                  className={clsx(
                    "h-1.5 w-1.5 rounded-full",
                    aiAvailable ? "bg-emerald-500" : "bg-amber-500",
                  )}
                />
                {health ? (aiAvailable ? "Available" : "Unavailable") : "Checking…"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 dark:text-slate-400">OWASP ZAP</span>
              <span
                className={clsx(
                  "inline-flex items-center gap-1.5 font-semibold",
                  zapAvailable
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-amber-600 dark:text-amber-400",
                )}
                title={health?.zap.detail ?? "Checking…"}
              >
                <span
                  className={clsx("h-1.5 w-1.5 rounded-full", zapAvailable ? "bg-emerald-500" : "bg-amber-500")}
                />
                {health ? (zapAvailable ? "Available" : "Unavailable") : "Checking…"}
              </span>
            </div>
          </div>
          <p className="rounded-lg bg-amber-50 px-3 py-2 text-[11px] leading-relaxed text-amber-800 ring-1 ring-inset ring-amber-200 dark:bg-amber-500/10 dark:text-amber-200 dark:ring-amber-500/20">
            Bundled lab or authorised website. Passive, non-destructive checks.
          </p>
          <p className="text-[10px] text-slate-400 dark:text-slate-500">
            Scanner v{health?.version ?? "1.0.0"} ·{" "}
            {health?.database.available ? "database OK" : "database status unknown"}
          </p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex items-center gap-3 border-b border-slate-200 bg-white/85 px-4 py-3 backdrop-blur dark:border-slate-800 dark:bg-ink-950/85 sm:px-6">
          <button
            type="button"
            className="btn-ghost lg:hidden"
            onClick={() => setSidebarOpen(true)}
            aria-label="Open navigation"
          >
            <Icon name="menu" />
          </button>
          <div className="min-w-0">
            <h1 className="truncate text-lg font-semibold tracking-tight text-slate-900 dark:text-white">
              {titleFor(location.pathname)}
            </h1>
            <p className="hidden text-xs text-slate-500 dark:text-slate-400 sm:block">
              Scanner facts and AI interpretation are stored and displayed separately.
            </p>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <span
              className={clsx(
                "hidden items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-semibold ring-1 ring-inset sm:inline-flex",
                aiAvailable
                  ? "bg-violet-50 text-violet-700 ring-violet-200 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-500/30"
                  : "bg-slate-100 text-slate-600 ring-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700",
              )}
              title={health?.ai.detail ?? ""}
            >
              <Icon name="sparkles" className="h-3.5 w-3.5" />
              {health?.ai.model ?? "AI"}
            </span>
            <button
              type="button"
              className="btn-secondary px-2.5"
              onClick={() => setDark((value) => !value)}
              aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
              title={dark ? "Light theme" : "Dark theme"}
            >
              <Icon name={dark ? "sun" : "moon"} className="h-4 w-4" />
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-7xl space-y-6">
            <Outlet />
          </div>
        </main>

        <footer className="border-t border-slate-200 px-4 py-4 text-center text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-500 sm:px-6">
          SENTINELAI · universal LLM-assisted web application security assessment · authorised passive testing only ·
          not a security certification
        </footer>
      </div>
      <AutoPdfWatcher />
    </div>
  );
}
