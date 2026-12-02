import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import type { Dashboard as DashboardData, Health } from "../lib/types";
import { duration, formatDate, shortId, timeAgo } from "../lib/format";
import { PostureTrendChart, SeverityByScanChart, SeverityDonut } from "../components/Charts";
import FindingsTable from "../components/FindingsTable";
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
  SeverityBadge,
  StatusBadge,
} from "../components/ui";

export default function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [dashboard, healthPayload] = await Promise.all([api.dashboard(), api.health()]);
      setData(dashboard);
      setHealth(healthPayload);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load the dashboard");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 20_000);
    return () => window.clearInterval(timer);
  }, [load]);

  if (loading) return <LoadingBlock message="Loading dashboard…" />;
  if (error && !data) return <ErrorBlock message={error} onRetry={load} />;
  if (!data) return null;

  const active = data.totals.running + data.totals.queued;
  const latest = data.latest_scan;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-sky-700 dark:text-sky-400">
            Passive assessment
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            SENTINELAI security overview
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Scanner findings, AI interpretations and human reviews are stored as separate layers. A finding is
            never marked confirmed just because a model rated it highly.
          </p>
        </div>
        <div className="flex gap-2">
          <button type="button" className="btn-secondary" onClick={load} aria-label="Refresh dashboard">
            <Icon name="refresh" className="h-4 w-4" /> Refresh
          </button>
          <Link to="/scan/new" className="btn-primary">
            <Icon name="radar" className="h-4 w-4" /> New scan
          </Link>
        </div>
      </div>

      {error ? <ErrorBlock message={error} onRetry={load} /> : null}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard label="Total scans" value={data.totals.scans} hint={`${data.totals.completed} completed`} />
        <MetricCard
          label="Total findings"
          value={data.totals.findings}
          hint={`${data.severity_counts.critical} critical · ${data.severity_counts.high} high`}
          tone={data.severity_counts.critical + data.severity_counts.high > 0 ? "danger" : "default"}
        />
        <MetricCard
          label="Active scans"
          value={active}
          hint={`${data.totals.running} running · ${data.totals.queued} queued`}
          tone={active > 0 ? "info" : "default"}
        />
        <MetricCard
          label="Failed scans"
          value={data.totals.failed}
          hint={`${data.totals.cancelled} cancelled`}
          tone={data.totals.failed > 0 ? "warning" : "default"}
        />
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Security posture"
          value={`${data.posture_score}/100`}
          hint="Severity-weighted aid, not a certification"
          tone={data.posture_score >= 80 ? "success" : data.posture_score >= 50 ? "warning" : "danger"}
          icon={<Icon name="shield" />}
        />
        <MetricCard
          label="Newly detected"
          value={data.new_count}
          hint="Versus the previous run of the latest target"
          tone={data.new_count > 0 ? "danger" : "default"}
          icon={<Icon name="alert" />}
        />
        <MetricCard
          label="Resolved"
          value={data.resolved_count}
          hint="No longer present in the latest comparable run"
          tone={data.resolved_count > 0 ? "success" : "default"}
          icon={<Icon name="check" />}
        />
        <MetricCard
          label="Attack surface"
          value={data.resources_total}
          hint={`${data.monitored_targets} active monitoring schedule(s)`}
          tone="info"
          icon={<Icon name="surface" />}
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel
          className="lg:col-span-2"
          title="Security posture trend"
          description="Derived from the severity mix of the most recent completed scans"
        >
          <PostureTrendChart data={data.posture_history} />
          <p className="mt-2 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
            A higher score means fewer weighted findings in these passive checks. It does not prove that the
            application is secure, and it is not comparable across unrelated targets.
          </p>
        </Panel>
        <Panel title="Continuous coverage" description="What the platform is currently tracking">
          <dl className="space-y-3 text-sm">
            <div className="flex items-center justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Active scans</dt>
              <dd className="font-bold tabular-nums">{data.active_scans}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Discovered resources</dt>
              <dd className="font-bold tabular-nums">{data.resources_total}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Monitoring schedules</dt>
              <dd className="font-bold tabular-nums">{data.monitored_targets}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Completed scans</dt>
              <dd className="font-bold tabular-nums">{data.totals.completed}</dd>
            </div>
          </dl>
          <div className="mt-4 flex flex-col gap-2">
            <Link to="/attack-surface" className="btn-secondary w-full">
              Attack surface intelligence
            </Link>
            <Link to="/monitoring" className="btn-secondary w-full">
              Continuous monitoring
            </Link>
            <Link to="/reports" className="btn-secondary w-full">
              Reports and comparisons
            </Link>
          </div>
        </Panel>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel title="Findings by scanner severity" description="Original scanner rating, before any AI opinion">
          <SeverityDonut counts={data.severity_counts} />
        </Panel>
        <Panel title="Severity per recent scan" description="Stacked counts for the six most recent scans">
          <SeverityByScanChart data={data.severity_by_scan} />
        </Panel>
        <Panel title="Local AI availability" description="Optional triage layer">
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              <div
                className={`grid h-11 w-11 place-items-center rounded-xl ${
                  data.ai_available
                    ? "bg-violet-500/10 text-violet-600 dark:text-violet-400"
                    : "bg-amber-500/10 text-amber-600 dark:text-amber-400"
                }`}
              >
                <Icon name="sparkles" />
              </div>
              <div className="min-w-0">
                <p className="text-sm font-semibold text-slate-800 dark:text-slate-100">
                  {data.ai_available ? "AI analysis available" : "AI analysis unavailable"}
                </p>
                <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                  {data.ai_model} · {health?.ai.detail ?? data.ai_detail ?? "checking"}
                </p>
              </div>
            </div>
            <Notice tone={data.ai_available ? "info" : "warning"}>
              {data.ai_available
                ? "The local model explains recorded evidence. It cannot create findings, cannot change scanner severity and never marks a finding as human-verified."
                : "Scans still run and store conventional findings. AI explanations are skipped and clearly marked unavailable."}
            </Notice>
            <dl className="grid grid-cols-2 gap-3 text-sm">
              <div>
                <dt className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">Provider</dt>
                <dd className="font-semibold text-slate-800 dark:text-slate-100">Ollama (local)</dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">Model</dt>
                <dd className="truncate font-mono text-xs text-slate-800 dark:text-slate-100">{data.ai_model}</dd>
              </div>
            </dl>
          </div>
        </Panel>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel
          className="lg:col-span-2"
          title="Latest scan"
          description={latest ? `${latest.target_label} · ${formatDate(latest.created_at)}` : undefined}
          actions={
            latest ? (
              <>
                <Link to={`/scans/${latest.id}`} className="btn-secondary">
                  Open scan
                </Link>
                <a
                  href={api.reportUrl(latest.id, "html")}
                  target="_blank"
                  rel="noreferrer"
                  className="btn-secondary"
                >
                  <Icon name="external" className="h-4 w-4" /> HTML report
                </a>
              </>
            ) : null
          }
        >
          {latest ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge status={latest.status} />
                <AiBadge status={latest.ai_status} />
                <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                  {latest.mode}
                </span>
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                  {shortId(latest.id)}
                </span>
                <span className="ml-auto text-xs text-slate-500 dark:text-slate-400">
                  {latest.status === "running" || latest.status === "queued"
                    ? duration(latest.started_at, null)
                    : duration(latest.started_at, latest.finished_at)}
                </span>
              </div>
              <ProgressBar value={latest.progress} stage={latest.stage} />
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                {(["Critical", "High", "Medium", "Low", "Informational"] as const).map((severity) => {
                  const key = severity.toLowerCase() as
                    | "critical"
                    | "high"
                    | "medium"
                    | "low"
                    | "informational";
                  return (
                    <div key={severity} className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
                      <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                        {severity}
                      </p>
                      <p className="mt-1 text-xl font-bold tabular-nums text-slate-800 dark:text-slate-100">
                        {latest.severity_counts[key]}
                      </p>
                    </div>
                  );
                })}
              </div>
              {latest.error_message ? (
                <Notice tone="danger" title="Scan error">
                  {latest.error_message}
                </Notice>
              ) : null}
              {latest.warning_message ? (
                <Notice tone="warning" title="Warnings">
                  {latest.warning_message}
                </Notice>
              ) : null}
            </div>
          ) : (
            <EmptyBlock
              title="No scans yet"
              action={
                <Link to="/scan/new" className="btn-primary">
                  Start the first lab scan
                </Link>
              }
            >
              The dashboard will populate after the first authorised Juice Shop scan.
            </EmptyBlock>
          )}
        </Panel>

        <Panel title="Recent scans" description="Newest first">
          {data.recent_scans.length ? (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800">
              {data.recent_scans.slice(0, 5).map((scan) => (
                <li key={scan.id} className="flex items-center gap-3 py-3 first:pt-0 last:pb-0">
                  <div className="min-w-0 flex-1">
                    <Link
                      to={`/scans/${scan.id}`}
                      className="block truncate text-sm font-semibold text-slate-800 hover:text-sky-700 dark:text-slate-100 dark:hover:text-sky-400"
                    >
                      {scan.target_label}
                    </Link>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {shortId(scan.id)} · {timeAgo(scan.created_at)}
                    </p>
                  </div>
                  <div className="text-right">
                    <StatusBadge status={scan.status} />
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                      {scan.findings_total} finding{scan.findings_total === 1 ? "" : "s"}
                    </p>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-500 dark:text-slate-400">No scans recorded.</p>
          )}
          <Link to="/scans" className="btn-ghost mt-3 w-full justify-center">
            View all scans <Icon name="arrowRight" className="h-4 w-4" />
          </Link>
        </Panel>
      </div>

      <Panel
        title="Recent findings"
        description="Scanner-detected observations across all scans"
        actions={
          <Link to="/findings" className="btn-secondary">
            Explore all findings
          </Link>
        }
      >
        <FindingsTable
          items={data.recent_findings}
          showScan
          emptyTitle="No findings recorded"
          emptyMessage="Run a scan to populate findings."
        />
      </Panel>

      <div className="grid gap-4 sm:grid-cols-3">
        <div className="card p-4">
          <p className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            <SeverityBadge severity="High" /> What "High" means here
          </p>
          <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            It is the scanner's initial rating. It is not a confirmed exploit and it is not a calibrated
            probability. Review the evidence before escalating.
          </p>
        </div>
        <div className="card p-4">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Absence of alerts
          </p>
          <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            A clean passive scan is not a passed security test. Only the crawled traffic and configured checks
            were assessed.
          </p>
        </div>
        <div className="card p-4">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Scope
          </p>
          <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            The bundled OWASP Juice Shop lab is approved. Any website you own or have written permission to test
            can be scanned after the operator confirms permission; one host, port and path prefix stay in scope.
            Private/LAN targets require an explicit server opt-in and cloud-metadata addresses are always blocked.
          </p>
        </div>
      </div>
    </div>
  );
}
