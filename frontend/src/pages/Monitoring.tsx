import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import clsx from "clsx";
import { api } from "../lib/api";
import type { AppConfig, MonitorFrequency, MonitorSchedule, ScanMode } from "../lib/types";
import { formatDate, shortId, timeAgo } from "../lib/format";
import {
  EmptyBlock,
  ErrorBlock,
  Icon,
  LoadingBlock,
  MetricCard,
  Notice,
  Panel,
} from "../components/ui";

const FREQUENCIES: Array<{ value: MonitorFrequency; label: string }> = [
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
  { value: "monthly", label: "Monthly" },
  { value: "manual", label: "Manual only" },
];

export default function Monitoring() {
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [schedules, setSchedules] = useState<MonitorSchedule[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [label, setLabel] = useState("");
  const [targetId, setTargetId] = useState("");
  const [customUrl, setCustomUrl] = useState("");
  const [mode, setMode] = useState<ScanMode>("checks_only");
  const [frequency, setFrequency] = useState<MonitorFrequency>("weekly");
  const [authorized, setAuthorized] = useState(false);
  const [notes, setNotes] = useState("");
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    try {
      const [configPayload, schedulePayload] = await Promise.all([api.config(), api.listMonitoring()]);
      setConfig(configPayload);
      setSchedules(schedulePayload.items);
      setTargetId((current) => current || configPayload.targets[0]?.id || "");
      setMode((current) => (configPayload.zap_available ? current : "checks_only"));
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load monitoring schedules");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const create = async () => {
    if (!config) return;
    if (!label.trim()) {
      setActionError("Give the schedule a label.");
      return;
    }
    if (!authorized) {
      setActionError("Confirm that authorisation is still valid for recurring scans.");
      return;
    }
    if (targetId === "custom" && !customUrl.trim()) {
      setActionError("Enter the authorised custom target URL.");
      return;
    }
    setCreating(true);
    setActionError(null);
    setMessage(null);
    try {
      const schedule = await api.createMonitor({
        label: label.trim(),
        target_id: targetId,
        target_url: targetId === "custom" ? customUrl.trim() : null,
        mode,
        frequency,
        authorization_confirmed: true,
        authorization_notes: notes.trim() || null,
      });
      setSchedules((current) => [schedule, ...current]);
      setLabel("");
      setCustomUrl("");
      setNotes("");
      setAuthorized(false);
      setMessage(`Schedule "${schedule.label}" created.`);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Could not create the schedule");
    } finally {
      setCreating(false);
    }
  };

  const runAction = async (schedule: MonitorSchedule, action: "run" | "pause" | "resume" | "revoke" | "delete") => {
    setBusyId(schedule.id);
    setActionError(null);
    setMessage(null);
    try {
      if (action === "delete") {
        await api.deleteMonitor(schedule.id);
        setSchedules((current) => current.filter((item) => item.id !== schedule.id));
        setMessage(`Schedule "${schedule.label}" deleted.`);
      } else if (action === "run") {
        const result = await api.runMonitor(schedule.id);
        setMessage(result.started ? `Scan ${shortId(result.scan_id ?? "")} queued.` : result.detail ?? "Scan not started.");
        await load();
      } else {
        const updated =
          action === "pause"
            ? await api.pauseMonitor(schedule.id)
            : action === "resume"
              ? await api.resumeMonitor(schedule.id)
              : await api.revokeMonitor(schedule.id);
        setSchedules((current) => current.map((item) => (item.id === updated.id ? updated : item)));
        setMessage(`Schedule "${updated.label}" is now ${updated.status}.`);
      }
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Monitoring action failed");
    } finally {
      setBusyId(null);
    }
  };

  if (loading) return <LoadingBlock message="Loading monitoring schedules…" />;
  if (error) return <ErrorBlock message={error} onRetry={load} />;

  const activeCount = schedules.filter((item) => item.status === "active").length;
  const pausedCount = schedules.filter((item) => item.status === "paused").length;
  const nextRun = schedules
    .filter((item) => item.status === "active" && item.next_run_at)
    .sort((a, b) => (a.next_run_at ?? "").localeCompare(b.next_run_at ?? ""))[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-sky-700 dark:text-sky-400">
            Continuous monitoring
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Scheduled re-assessment of authorised targets
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Each run goes through the same scope, DNS, metadata and authorisation checks as a manual scan. Pause,
            resume or revoke a schedule at any time; history is preserved.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" onClick={load}>
            <Icon name="refresh" className="h-4 w-4" /> Refresh
          </button>
          <Link to="/scan/new" className="btn-primary">
            <Icon name="radar" className="h-4 w-4" /> Manual scan
          </Link>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard label="Schedules" value={schedules.length} hint={`${activeCount} active`} icon={<Icon name="calendar" />} />
        <MetricCard label="Paused" value={pausedCount} hint="Retained, not running" tone={pausedCount ? "warning" : "default"} />
        <MetricCard
          label="Next run"
          value={nextRun?.next_run_at ? formatDate(nextRun.next_run_at) : "—"}
          hint={nextRun?.label ?? "No active schedule"}
          tone="info"
        />
        <MetricCard
          label="Scheduler"
          value={config ? "Ready" : "—"}
          hint="Background scheduler runs through the scan service"
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-[24rem_1fr]">
        <Panel title="New schedule" description="Recurring scans require a fresh authorisation attestation">
          <div className="space-y-4">
            <div>
              <label className="label" htmlFor="monitor-label">
                Label
              </label>
              <input
                id="monitor-label"
                className="input"
                placeholder="Production API weekly check"
                value={label}
                onChange={(event) => setLabel(event.target.value)}
                maxLength={200}
              />
            </div>
            <div>
              <label className="label" htmlFor="monitor-target">
                Target
              </label>
              <select
                id="monitor-target"
                className="input"
                value={targetId}
                onChange={(event) => setTargetId(event.target.value)}
              >
                {(config?.targets ?? []).map((target) => (
                  <option key={target.id} value={target.id}>
                    {target.label}
                  </option>
                ))}
                {config?.custom_targets_allowed ? <option value="custom">Authorised custom website…</option> : null}
              </select>
            </div>
            {targetId === "custom" ? (
              <div>
                <label className="label" htmlFor="monitor-url">
                  Custom target URL
                </label>
                <input
                  id="monitor-url"
                  className="input"
                  placeholder="https://example.com:8443/app"
                  value={customUrl}
                  onChange={(event) => setCustomUrl(event.target.value)}
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  One host, port and path prefix stay in scope. Cloud-metadata addresses are always blocked.
                </p>
              </div>
            ) : null}
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="monitor-mode">
                  Mode
                </label>
                <select
                  id="monitor-mode"
                  className="input"
                  value={mode}
                  onChange={(event) => setMode(event.target.value as ScanMode)}
                >
                  <option value="checks_only">Configuration checks only</option>
                  <option value="passive" disabled={!config?.zap_available}>
                    Passive ZAP {config?.zap_available ? "" : "(unavailable)"}
                  </option>
                </select>
              </div>
              <div>
                <label className="label" htmlFor="monitor-frequency">
                  Frequency
                </label>
                <select
                  id="monitor-frequency"
                  className="input"
                  value={frequency}
                  onChange={(event) => setFrequency(event.target.value as MonitorFrequency)}
                >
                  {FREQUENCIES.map((entry) => (
                    <option key={entry.value} value={entry.value}>
                      {entry.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div>
              <label className="label" htmlFor="monitor-notes">
                Authorisation notes (optional)
              </label>
              <textarea
                id="monitor-notes"
                className="input min-h-[70px]"
                maxLength={500}
                placeholder="Ticket or approval reference"
                value={notes}
                onChange={(event) => setNotes(event.target.value)}
              />
            </div>
            <label className="flex items-start gap-3 rounded-lg border border-amber-300/70 bg-amber-50 p-3 text-xs leading-relaxed text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-100">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 shrink-0 accent-amber-600"
                checked={authorized}
                onChange={(event) => setAuthorized(event.target.checked)}
              />
              <span>
                I confirm the target owner still authorises recurring passive assessments, and I will pause or revoke
                this schedule if that changes.
              </span>
            </label>
            {actionError ? <ErrorBlock title="Monitoring action failed" message={actionError} /> : null}
            {message ? <Notice tone="info">{message}</Notice> : null}
            <button
              type="button"
              className="btn-primary w-full"
              onClick={create}
              disabled={creating}
            >
              {creating ? "Creating…" : "Create schedule"}
              <Icon name="calendar" className="h-4 w-4" />
            </button>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              The scheduler polls in the background. If another scan is running, a due schedule retries on the next
              tick.
            </p>
          </div>
        </Panel>

        <Panel
          title="Schedules"
          description={`${schedules.length} schedule(s); revoking is permanent`}
        >
          {schedules.length ? (
            <div className="space-y-3">
              {schedules.map((schedule) => (
                <article
                  key={schedule.id}
                  className={clsx(
                    "rounded-xl border p-4",
                    schedule.status === "active"
                      ? "border-slate-200 dark:border-slate-700"
                      : "border-amber-200 bg-amber-50/40 dark:border-amber-900/50 dark:bg-amber-950/10",
                  )}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={clsx(
                            "chip",
                            schedule.status === "active"
                              ? "bg-emerald-500/10 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300"
                              : schedule.status === "paused"
                                ? "bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300"
                                : "bg-red-500/10 text-red-700 ring-red-500/30 dark:text-red-300",
                          )}
                        >
                          {schedule.status}
                        </span>
                        <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                          {schedule.frequency}
                        </span>
                        <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                          {schedule.mode}
                        </span>
                      </div>
                      <h3 className="mt-2 text-sm font-semibold text-slate-900 dark:text-white">{schedule.label}</h3>
                      <p className="break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {schedule.target_url ?? schedule.target_id}
                      </p>
                    </div>
                    <div className="text-right text-[11px] text-slate-500 dark:text-slate-400">
                      <p>Last run: {schedule.last_run_at ? timeAgo(schedule.last_run_at) : "never"}</p>
                      <p>Next run: {schedule.next_run_at ? formatDate(schedule.next_run_at) : "—"}</p>
                    </div>
                  </div>

                  {schedule.last_error ? (
                    <div className="mt-3">
                      <Notice tone="danger" title="Last error">
                        {schedule.last_error}
                      </Notice>
                    </div>
                  ) : null}

                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    {schedule.last_scan_id ? (
                      <Link to={`/scans/${schedule.last_scan_id}`} className="btn-secondary">
                        Last scan {shortId(schedule.last_scan_id)}
                      </Link>
                    ) : null}
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => runAction(schedule, "run")}
                      disabled={busyId === schedule.id || schedule.status !== "active"}
                    >
                      Run now
                    </button>
                    {schedule.status === "active" ? (
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => runAction(schedule, "pause")}
                        disabled={busyId === schedule.id}
                      >
                        Pause
                      </button>
                    ) : null}
                    {schedule.status === "paused" ? (
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => runAction(schedule, "resume")}
                        disabled={busyId === schedule.id}
                      >
                        Resume
                      </button>
                    ) : null}
                    {schedule.status !== "revoked" ? (
                      <button
                        type="button"
                        className="btn-danger"
                        onClick={() => runAction(schedule, "revoke")}
                        disabled={busyId === schedule.id}
                      >
                        Revoke
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn-ghost ml-auto"
                      onClick={() => runAction(schedule, "delete")}
                      disabled={busyId === schedule.id}
                    >
                      Delete
                    </button>
                  </div>
                </article>
              ))}
            </div>
          ) : (
            <EmptyBlock title="No schedules yet">
              Create a schedule to re-run the same authorised passive assessment automatically. Every run is recorded
              as a normal scan, so you can compare findings over time.
            </EmptyBlock>
          )}
        </Panel>
      </div>
    </div>
  );
}
