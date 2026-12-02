import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import type { ScanList, ScanStatus } from "../lib/types";
import { duration, formatDate, shortId } from "../lib/format";
import { AiBadge, EmptyBlock, ErrorBlock, Icon, LoadingBlock, Panel, SeverityBadge, StatusBadge } from "../components/ui";

const FILTERS: Array<{ label: string; value: ScanStatus | "all" }> = [
  { label: "All", value: "all" },
  { label: "Completed", value: "completed" },
  { label: "Running", value: "running" },
  { label: "Queued", value: "queued" },
  { label: "Failed", value: "failed" },
  { label: "Cancelled", value: "cancelled" },
];

export default function ScanHistory() {
  const [data, setData] = useState<ScanList | null>(null);
  const [filter, setFilter] = useState<ScanStatus | "all">("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const payload = await api.listScans({ limit: 200, status: filter === "all" ? undefined : filter });
      setData(payload);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load scans");
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    setLoading(true);
    load();
  }, [load]);

  useEffect(() => {
    const hasActive = data?.items.some((scan) => scan.status === "running" || scan.status === "queued");
    if (!hasActive) return;
    const timer = window.setInterval(load, 3000);
    return () => window.clearInterval(timer);
  }, [data, load]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Scan history</h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Every scan keeps its configuration, original scanner findings, AI analyses and failure details.
          </p>
        </div>
        <Link to="/scan/new" className="btn-primary">
          <Icon name="radar" className="h-4 w-4" /> New scan
        </Link>
      </div>

      <div className="flex flex-wrap gap-2">
        {FILTERS.map((entry) => (
          <button
            key={entry.value}
            type="button"
            onClick={() => setFilter(entry.value)}
            className={filter === entry.value ? "btn-primary px-3 py-1.5" : "btn-secondary px-3 py-1.5"}
          >
            {entry.label}
          </button>
        ))}
        <button type="button" className="btn-ghost px-3 py-1.5" onClick={load} aria-label="Refresh scans">
          <Icon name="refresh" className="h-4 w-4" /> Refresh
        </button>
      </div>

      {error ? <ErrorBlock message={error} onRetry={load} /> : null}
      {loading && !data ? <LoadingBlock message="Loading scans…" /> : null}

      {data ? (
        <Panel
          title={`${data.total} scan${data.total === 1 ? "" : "s"}`}
          description="Click a scan id to see progress, findings and reports"
        >
          {data.items.length ? (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 dark:divide-slate-800">
                <thead className="bg-slate-50 dark:bg-ink-850">
                  <tr>
                    <th className="th">Scan</th>
                    <th className="th">Target</th>
                    <th className="th">Mode</th>
                    <th className="th">Status</th>
                    <th className="th">Findings</th>
                    <th className="th hidden sm:table-cell">AI</th>
                    <th className="th hidden md:table-cell">Created</th>
                    <th className="th hidden md:table-cell">Duration</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.items.map((scan) => (
                    <tr key={scan.id} className="transition hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="td">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="font-mono text-xs font-semibold text-sky-700 hover:underline dark:text-sky-400"
                        >
                          {shortId(scan.id)}
                        </Link>
                      </td>
                      <td className="td max-w-xs">
                        <p className="truncate font-medium text-slate-800 dark:text-slate-100">{scan.target_label}</p>
                        <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{scan.target_url}</p>
                      </td>
                      <td className="td">
                        <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                          {scan.mode}
                        </span>
                      </td>
                      <td className="td">
                        <StatusBadge status={scan.status} />
                        {scan.status === "running" ? (
                          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{scan.progress}%</p>
                        ) : null}
                      </td>
                      <td className="td">
                        <div className="flex flex-wrap gap-1">
                          {scan.severity_counts.critical > 0 ? (
                            <SeverityBadge severity="Critical" />
                          ) : null}
                          {scan.severity_counts.high > 0 ? <SeverityBadge severity="High" /> : null}
                          {scan.severity_counts.medium > 0 ? <SeverityBadge severity="Medium" /> : null}
                          {scan.severity_counts.low > 0 ? <SeverityBadge severity="Low" /> : null}
                          <span className="ml-1 text-xs text-slate-500 dark:text-slate-400">
                            {scan.findings_total} total
                          </span>
                        </div>
                      </td>
                      <td className="td hidden sm:table-cell">
                        <AiBadge status={scan.ai_status} />
                      </td>
                      <td className="td hidden whitespace-nowrap text-xs text-slate-500 dark:text-slate-400 md:table-cell">
                        {formatDate(scan.created_at)}
                      </td>
                      <td className="td hidden whitespace-nowrap text-xs text-slate-500 dark:text-slate-400 md:table-cell">
                        {duration(scan.started_at, scan.finished_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyBlock
              title="No scans in this view"
              action={
                <Link to="/scan/new" className="btn-primary">
                  Start a scan
                </Link>
              }
            >
              Change the filter or start a new authorised lab scan.
            </EmptyBlock>
          )}
        </Panel>
      ) : null}
    </div>
  );
}
