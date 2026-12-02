import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import type { AppConfig, Health } from "../lib/types";
import { formatDate } from "../lib/format";
import {
  ErrorBlock,
  Icon,
  LoadingBlock,
  Notice,
  Panel,
} from "../components/ui";

function StatusDot({ available }: { available: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-semibold ${
        available ? "text-emerald-600 dark:text-emerald-400" : "text-amber-600 dark:text-amber-400"
      }`}
    >
      <span className={`h-2 w-2 rounded-full ${available ? "bg-emerald-500" : "bg-amber-500"}`} />
      {available ? "Available" : "Unavailable"}
    </span>
  );
}

export default function Integrations() {
  const [health, setHealth] = useState<Health | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [healthPayload, configPayload] = await Promise.all([api.health(), api.config()]);
      setHealth(healthPayload);
      setConfig(configPayload);
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load integration status");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 30_000);
    return () => window.clearInterval(timer);
  }, [load]);

  if (loading) return <LoadingBlock message="Loading integration status…" />;
  if (error && !health) return <ErrorBlock message={error} onRetry={load} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-sky-700 dark:text-sky-400">
            Integrations
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Local services and honest availability
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            SENTINELAI runs with a local backend, SQLite, an optional local Ollama model and an optional OWASP ZAP
            container. No cloud service is required, and no integration is claimed unless the backend reports it as
            available.
          </p>
        </div>
        <button type="button" className="btn-secondary" onClick={load}>
          <Icon name="refresh" className="h-4 w-4" /> Refresh status
        </button>
      </div>

      {error ? <ErrorBlock message={error} onRetry={load} /> : null}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="card p-5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Backend + database
            </p>
            <Icon name="shield" className="h-5 w-5 text-slate-400" />
          </div>
          <p className="mt-2 text-lg font-bold text-slate-800 dark:text-slate-100">FastAPI + SQLite</p>
          <StatusDot available={health?.database.available ?? false} />
          <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
            {health?.database.detail ?? "Database status is reported by /api/health."}
          </p>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Local AI
            </p>
            <Icon name="brain" className="h-5 w-5 text-slate-400" />
          </div>
          <p className="mt-2 text-lg font-bold text-slate-800 dark:text-slate-100">
            {config?.ai_provider ?? "Ollama"}
          </p>
          <StatusDot available={health?.ai.available ?? false} />
          <p className="mt-2 break-all text-[11px] text-slate-500 dark:text-slate-400">
            {health?.ai.model ?? config?.ai_model ?? "no model reported"}
          </p>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              OWASP ZAP
            </p>
            <Icon name="radar" className="h-5 w-5 text-slate-400" />
          </div>
          <p className="mt-2 text-lg font-bold text-slate-800 dark:text-slate-100">Passive ZAP</p>
          <StatusDot available={health?.zap.available ?? false} />
          <p className="mt-2 break-all text-[11px] text-slate-500 dark:text-slate-400">
            {health?.zap.url ?? health?.zap.detail ?? "ZAP URL is not exposed."}
          </p>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Report engine
            </p>
            <Icon name="report" className="h-5 w-5 text-slate-400" />
          </div>
          <p className="mt-2 text-lg font-bold text-slate-800 dark:text-slate-100">HTML + PDF</p>
          <StatusDot available={Boolean(health)} />
          <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">Generated locally from stored scan data.</p>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel title="API surface" description="Live links served by this deployment">
          <ul className="space-y-3 text-sm">
            <li className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
              <span>
                <span className="font-semibold">Interactive API documentation</span>
                <span className="block text-xs text-slate-500 dark:text-slate-400">FastAPI Swagger UI</span>
              </span>
              <a href="/docs" target="_blank" rel="noreferrer" className="btn-secondary">
                Open /docs
              </a>
            </li>
            <li className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
              <span>
                <span className="font-semibold">OpenAPI schema</span>
                <span className="block text-xs text-slate-500 dark:text-slate-400">Machine-readable API contract</span>
              </span>
              <a href="/openapi.json" target="_blank" rel="noreferrer" className="btn-secondary">
                Open /openapi.json
              </a>
            </li>
            <li className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
              <span>
                <span className="font-semibold">Health check</span>
                <span className="block text-xs text-slate-500 dark:text-slate-400">Backend, AI, ZAP and database</span>
              </span>
              <a href="/api/health" target="_blank" rel="noreferrer" className="btn-secondary">
                Open /api/health
              </a>
            </li>
            <li className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
              <span>
                <span className="font-semibold">Effective settings</span>
                <span className="block text-xs text-slate-500 dark:text-slate-400">Secrets are never returned</span>
              </span>
              <Link to="/settings" className="btn-secondary">
                Settings page
              </Link>
            </li>
          </ul>
        </Panel>

        <Panel title="Runtime configuration" description="Reported by the backend, not invented by the UI">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Application</dt>
              <dd className="font-semibold">{config?.app_name ?? "SENTINELAI"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Version</dt>
              <dd className="font-mono text-xs">{health?.version ?? config?.version ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Environment</dt>
              <dd className="font-mono text-xs">{config?.environment ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Network mode</dt>
              <dd className="font-mono text-xs">{config?.lab_network_mode ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Custom targets</dt>
              <dd className="font-medium">{config?.custom_targets_allowed ? "allowed" : "disabled"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Private targets</dt>
              <dd className={`font-medium ${config?.private_targets_allowed ? "text-amber-600" : "text-emerald-600"}`}>
                {config?.private_targets_allowed ? "opt-in enabled" : "blocked"}
              </dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">ZAP configured</dt>
              <dd className="font-medium">{config?.zap_configured ? "yes" : "no"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Last checked</dt>
              <dd className="text-xs">{formatDate(health?.timestamp)}</dd>
            </div>
          </dl>
        </Panel>
      </div>

      <Panel title="Bundled lab targets" description="Approved local targets available to the scan launcher">
        {config?.targets.length ? (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Kind</th>
                  <th>Display URL</th>
                  <th>Internal URL</th>
                  <th>Scope note</th>
                </tr>
              </thead>
              <tbody>
                {config.targets.map((target) => (
                  <tr key={target.id}>
                    <td className="font-semibold">{target.label}</td>
                    <td className="text-xs">{target.kind}</td>
                    <td className="break-all font-mono text-xs">{target.display_url}</td>
                    <td className="break-all font-mono text-xs">{target.internal_url}</td>
                    <td className="max-w-sm text-xs">{target.scope_note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-slate-500 dark:text-slate-400">No bundled targets are configured.</p>
        )}
      </Panel>

      <Notice tone="info" title="What is deliberately not integrated">
        This release does not claim SIEM, ticketing, Slack, cloud scanning or third-party vulnerability feeds. Those
        would require credentials and explicit configuration. The platform stays local and reproducible for the
        university assessment. Authenticated scanning and role-based access are documented limitations in the delivery
        report.
      </Notice>
    </div>
  );
}
