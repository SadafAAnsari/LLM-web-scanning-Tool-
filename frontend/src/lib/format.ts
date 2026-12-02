import type { HumanStatus, Severity } from "./types";

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value.endsWith("Z") ? value : `${value}Z`);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function timeAgo(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value.endsWith("Z") ? value : `${value}Z`);
  const diff = Date.now() - date.getTime();
  if (Number.isNaN(diff)) return value;
  const minutes = Math.round(diff / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.round(hours / 24);
  return `${days} d ago`;
}

export function duration(start: string | null, end: string | null): string {
  if (!start) return "—";
  const startDate = new Date(start.endsWith("Z") ? start : `${start}Z`);
  const endDate = end ? new Date(end.endsWith("Z") ? end : `${end}Z`) : new Date();
  const seconds = Math.max(0, Math.round((endDate.getTime() - startDate.getTime()) / 1000));
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

export const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low", "Informational"];

export const SEVERITY_COLOURS: Record<Severity, string> = {
  Critical: "#991b1b",
  High: "#dc2626",
  Medium: "#d97706",
  Low: "#0284c7",
  Informational: "#64748b",
};

export const SEVERITY_CHIP: Record<Severity, string> = {
  Critical: "bg-red-900/20 text-red-700 ring-red-600/30 dark:text-red-300",
  High: "bg-red-500/10 text-red-600 ring-red-500/30 dark:text-red-300",
  Medium: "bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300",
  Low: "bg-sky-500/10 text-sky-700 ring-sky-500/30 dark:text-sky-300",
  Informational: "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
};

export const STATUS_CHIP: Record<string, string> = {
  queued: "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
  running: "bg-sky-500/10 text-sky-700 ring-sky-500/30 dark:text-sky-300",
  completed: "bg-emerald-500/10 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300",
  failed: "bg-red-500/10 text-red-700 ring-red-500/30 dark:text-red-300",
  cancelled: "bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300",
};

export const AI_CHIP: Record<string, string> = {
  pending: "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
  completed: "bg-violet-500/10 text-violet-700 ring-violet-500/30 dark:text-violet-300",
  partial: "bg-violet-500/10 text-violet-700 ring-violet-500/30 dark:text-violet-300",
  failed: "bg-red-500/10 text-red-700 ring-red-500/30 dark:text-red-300",
  unavailable: "bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300",
  disabled: "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
  skipped: "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
};

export const HUMAN_LABEL: Record<HumanStatus, string> = {
  unreviewed: "Unreviewed",
  confirmed: "Human confirmed",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
};

export const HUMAN_CHIP: Record<HumanStatus, string> = {
  unreviewed: "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
  confirmed: "bg-emerald-500/10 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300",
  false_positive: "bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300",
  accepted_risk: "bg-sky-500/10 text-sky-700 ring-sky-500/30 dark:text-sky-300",
};

export function severityTotal(counts: {
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
}): number {
  return counts.critical + counts.high + counts.medium + counts.low + counts.informational;
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}
