import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import type { AuditList, EffectiveSettings } from "../lib/types";
import { formatDate } from "../lib/format";
import {
  EmptyBlock,
  ErrorBlock,
  Icon,
  LoadingBlock,
  Notice,
  Panel,
} from "../components/ui";

export default function Settings() {
  const [settings, setSettings] = useState<EffectiveSettings | null>(null);
  const [audit, setAudit] = useState<AuditList | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [event, setEvent] = useState("");

  const loadSettings = useCallback(async () => {
    try {
      const payload = await api.settings();
      setSettings(payload);
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load effective settings");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadAudit = useCallback(async () => {
    try {
      const payload = await api.audit({ limit: 100, event: event || undefined });
      setAudit(payload);
      setAuditError(null);
    } catch (cause) {
      setAuditError(cause instanceof Error ? cause.message : "Failed to load the audit log");
    }
  }, [event]);

  useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  useEffect(() => {
    loadAudit();
  }, [loadAudit]);

  if (loading) return <LoadingBlock message="Loading effective settings…" />;
  if (error) return <ErrorBlock message={error} onRetry={loadSettings} />;
  if (!settings) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-sky-700 dark:text-sky-400">
            Settings and audit
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Read-only effective configuration
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Values come from the server environment. Changes are made through environment variables and require a
            backend restart, so a browser cannot silently weaken scope controls.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" onClick={loadSettings}>
            <Icon name="refresh" className="h-4 w-4" /> Reload settings
          </button>
          <Link to="/scan/new" className="btn-primary">
            <Icon name="radar" className="h-4 w-4" /> New scan
          </Link>
        </div>
      </div>

      <Notice tone="info" title="Secrets are never returned">
        {settings.secrets_note}
      </Notice>

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel title="Scope and limits" description="Enforced by the backend on every scan">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Application</dt>
              <dd className="text-right font-semibold">{settings.app_name}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Full name</dt>
              <dd className="text-right text-xs">{settings.app_full_name}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Environment</dt>
              <dd className="font-mono text-xs">{settings.environment}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Version</dt>
              <dd className="font-mono text-xs">{settings.version}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Network mode</dt>
              <dd className="font-mono text-xs">{settings.scope.lab_network_mode}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Custom targets</dt>
              <dd className="font-medium">{settings.scope.allow_custom_targets ? "allowed" : "disabled"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Private targets</dt>
              <dd className={`font-medium ${settings.scope.allow_private_targets ? "text-amber-600" : "text-emerald-600"}`}>
                {settings.scope.allow_private_targets ? "opt-in enabled" : "blocked"}
              </dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Max requests</dt>
              <dd className="tabular-nums">{settings.scope.max_requests}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Time limit</dt>
              <dd className="tabular-nums">{settings.scope.max_duration_seconds}s</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Crawl depth</dt>
              <dd className="tabular-nums">{settings.scope.crawl_depth}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Request timeout</dt>
              <dd className="tabular-nums">{settings.scope.request_timeout_seconds}s</dd>
            </div>
          </dl>
        </Panel>

        <Panel title="Reconnaissance and monitoring" description="Automatic discovery and scheduler limits">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Recon enabled</dt>
              <dd className="font-medium">{settings.recon.enabled ? "yes" : "no"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Max recon pages</dt>
              <dd className="tabular-nums">{settings.recon.max_pages}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Max resources</dt>
              <dd className="tabular-nums">{settings.recon.max_resources}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Monitoring enabled</dt>
              <dd className="font-medium">{settings.monitoring.enabled ? "yes" : "no"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Scheduler poll</dt>
              <dd className="tabular-nums">{settings.monitoring.poll_seconds}s</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Max schedules</dt>
              <dd className="tabular-nums">{settings.monitoring.max_schedules}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">AI enabled</dt>
              <dd className="font-medium">{settings.ai.enabled ? "yes" : "no"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">AI provider</dt>
              <dd className="font-mono text-xs">{settings.ai.provider}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">AI model</dt>
              <dd className="break-all text-right font-mono text-xs">{settings.ai.model}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">AI findings per scan</dt>
              <dd className="tabular-nums">{settings.ai.max_findings_per_scan}</dd>
            </div>
          </dl>
        </Panel>
      </div>

      <Panel title="Report attribution" description="Used in generated HTML and PDF reports">
        <dl className="grid gap-4 sm:grid-cols-2">
          <div>
            <dt className="section-label">Author</dt>
            <dd className="mt-1 text-sm font-medium">{settings.reports.author}</dd>
          </div>
          <div>
            <dt className="section-label">Organisation</dt>
            <dd className="mt-1 text-sm font-medium">{settings.reports.organisation}</dd>
          </div>
        </dl>
      </Panel>

      <Panel
        title="Audit log"
        description="Append-only scope-sensitive events; secrets are redacted"
        actions={
          <>
            <select className="input max-w-[13rem]" value={event} onChange={(e) => setEvent(e.target.value)} aria-label="Filter audit event">
              <option value="">All events</option>
              <option value="scan.created">scan.created</option>
              <option value="scan.completed">scan.completed</option>
              <option value="scan.cancelled">scan.cancelled</option>
              <option value="scan.failed">scan.failed</option>
              <option value="monitoring.created">monitoring.created</option>
              <option value="monitoring.scan_started">monitoring.scan_started</option>
              <option value="remediation.generated">remediation.generated</option>
            </select>
            <button type="button" className="btn-secondary" onClick={loadAudit}>
              <Icon name="refresh" className="h-4 w-4" /> Refresh
            </button>
          </>
        }
      >
        {auditError ? <ErrorBlock message={auditError} /> : null}
        {audit?.items.length ? (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Event</th>
                  <th>Actor</th>
                  <th>Target</th>
                  <th>Scan</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {audit.items.map((entry) => (
                  <tr key={entry.id}>
                    <td className="whitespace-nowrap text-xs text-slate-500 dark:text-slate-400">
                      {formatDate(entry.created_at)}
                    </td>
                    <td className="font-mono text-xs">{entry.event}</td>
                    <td className="text-xs">{entry.actor}</td>
                    <td className="max-w-xs break-all text-xs">{entry.target ?? "—"}</td>
                    <td className="font-mono text-xs">
                      {entry.scan_id ? (
                        <Link to={`/scans/${entry.scan_id}`} className="text-sky-700 underline dark:text-sky-400">
                          {entry.scan_id.slice(0, 8)}
                        </Link>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="max-w-sm">
                      <code className="break-all text-[11px] text-slate-500 dark:text-slate-400">
                        {JSON.stringify(entry.detail)}
                      </code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyBlock title="No audit entries">Scope-sensitive actions will appear here after the first scan or schedule.</EmptyBlock>
        )}
      </Panel>

      <Panel title="Changing configuration" description="Server-side environment variables only">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-700">
            <p className="font-semibold">Scope controls</p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              <code className="font-mono">ALLOW_CUSTOM_TARGETS</code>,{" "}
              <code className="font-mono">ALLOW_PRIVATE_TARGETS</code>,{" "}
              <code className="font-mono">SCAN_MAX_REQUESTS</code>, <code className="font-mono">SCAN_MAX_DURATION_SECONDS</code>
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-700">
            <p className="font-semibold">AI and monitoring</p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              <code className="font-mono">AI_ENABLED</code>, <code className="font-mono">OLLAMA_MODEL</code>,{" "}
              <code className="font-mono">MONITORING_ENABLED</code>, <code className="font-mono">MONITORING_POLL_SECONDS</code>
            </p>
          </div>
        </div>
        <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
          See <code className="font-mono">.env.example</code>, the README and the installation guide for the complete
          list. Restart the backend after changing values.
        </p>
      </Panel>
    </div>
  );
}
