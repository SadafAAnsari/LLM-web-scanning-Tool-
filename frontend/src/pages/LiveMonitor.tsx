import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import type { Scan } from "../lib/types";
import { duration, formatDate, shortId, timeAgo } from "../lib/format";
import {
  AiBadge,
  EmptyBlock,
  ErrorBlock,
  Icon,
  LoadingBlock,
  MetricCard,
  Notice,
  Panel,
  ProgressBar,
  StatusBadge,
} from "../components/ui";

const ACTIVE = new Set(["queued", "running"]);

export default function LiveMonitor() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const load = useCallback(async () => {
    try {
      const payload = await api.listScans({ limit: 40 });
      setScans(payload.items);
      setLastUpdated(new Date());
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load live scan state");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 3000);
    return () => window.clearInterval(timer);
  }, [load]);

  const active = useMemo(() => scans.filter((scan) => ACTIVE.has(scan.status)), [scans]);
  const finished = useMemo(() => scans.filter((scan) => !ACTIVE.has(scan.status)).slice(0, 12), [scans]);

  if (loading) return <LoadingBlock message="Loading live scan monitor…" />;
  if (error && !scans.length) return <ErrorBlock message={error} onRetry={load} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-sky-700 dark:text-sky-400">
            Live scan monitor
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Real worker progress, polled from the backend
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Only one scan runs at a time in this release. Progress, stage and warning messages are reported by the
            backend worker; this page never invents activity.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" onClick={load}>
            <Icon name="refresh" className="h-4 w-4" /> Refresh now
          </button>
          <Link to="/scan/new" className="btn-primary">
            <Icon name="radar" className="h-4 w-4" /> New scan
          </Link>
        </div>
      </div>

      {error ? <ErrorBlock message={error} onRetry={load} /> : null}

      <div className="grid gap-4 sm:grid-cols-3">
        <MetricCard
          label="Active scans"
          value={active.length}
          hint={active.length ? "Worker has an active job" : "Idle"}
          tone={active.length ? "info" : "default"}
          icon={<Icon name="activity" />}
        />
        <MetricCard
          label="Runs recorded"
          value={scans.length}
          hint="Most recent 40 scans"
          icon={<Icon name="history" />}
        />
        <MetricCard
          label="Last refresh"
          value={lastUpdated ? lastUpdated.toLocaleTimeString() : "—"}
          hint="Refreshes every 3 seconds"
          icon={<Icon name="refresh" />}
        />
      </div>

      <Panel
        title="Active scans"
        description={active.length ? "Live progress from the scan worker" : "No scan is queued or running"}
        actions={<span className="chip bg-sky-500/10 text-sky-700 ring-sky-500/30 dark:text-sky-300">auto-refresh</span>}
      >
        {active.length ? (
          <div className="space-y-4">
            {active.map((scan) => (
              <article
                key={scan.id}
                className="rounded-xl border border-sky-200 bg-sky-50/50 p-4 dark:border-sky-900/50 dark:bg-sky-950/20"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge status={scan.status} />
                      <AiBadge status={scan.ai_status} />
                      <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                        {scan.mode}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {shortId(scan.id)}
                      </span>
                    </div>
                    <h3 className="mt-2 break-all text-sm font-semibold text-slate-900 dark:text-white">
                      {scan.target_label}
                    </h3>
                    <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{scan.target_url}</p>
                  </div>
                  <div className="text-right text-xs text-slate-500 dark:text-slate-400">
                    <p>{duration(scan.started_at, null)}</p>
                    <p>{scan.findings_total} finding(s)</p>
                  </div>
                </div>
                <div className="mt-4">
                  <ProgressBar value={scan.progress} stage={scan.stage} />
                </div>
                {scan.warning_message ? (
                  <div className="mt-3">
                    <Notice tone="warning" title="Warnings">
                      {scan.warning_message}
                    </Notice>
                  </div>
                ) : null}
                <div className="mt-3 flex flex-wrap gap-2">
                  <Link to={`/scans/${scan.id}`} className="btn-secondary">
                    Open scan
                  </Link>
                  <Link to={`/attack-surface?scan=${scan.id}`} className="btn-secondary">
                    Attack surface
                  </Link>
                </div>
              </article>
            ))}
          </div>
        ) : (
          <EmptyBlock
            title="The worker is idle"
            action={
              <Link to="/scan/new" className="btn-primary">
                Start an authorised scan
              </Link>
            }
          >
            Active scans appear here as soon as they are queued. This page polls the real scan API.
          </EmptyBlock>
        )}
      </Panel>

      <Panel title="Recently finished" description="Most recent completed, failed or cancelled runs">
        {finished.length ? (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Finished</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {finished.map((scan) => (
                  <tr key={scan.id}>
                    <td className="font-mono text-xs">{shortId(scan.id)}</td>
                    <td className="max-w-xs break-all">{scan.target_label}</td>
                    <td>
                      <StatusBadge status={scan.status} />
                    </td>
                    <td className="tabular-nums">{scan.findings_total}</td>
                    <td className="text-xs text-slate-500 dark:text-slate-400">
                      {scan.finished_at ? `${formatDate(scan.finished_at)} · ${timeAgo(scan.finished_at)}` : "—"}
                    </td>
                    <td>
                      <Link to={`/scans/${scan.id}`} className="btn-ghost">
                        Open
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-slate-500 dark:text-slate-400">No finished scans yet.</p>
        )}
      </Panel>
    </div>
  );
}
