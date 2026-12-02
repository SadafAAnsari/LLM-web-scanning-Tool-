import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../lib/api";
import type { AppConfig, FindingList, Scan } from "../lib/types";
import { shortId } from "../lib/format";
import {
  AiBadge,
  EmptyBlock,
  ErrorBlock,
  Icon,
  LoadingBlock,
  MetricCard,
  Notice,
  Panel,
  SeverityBadge,
  StatusBadge,
} from "../components/ui";

export default function AiAnalyst() {
  const [params, setParams] = useSearchParams();
  const selected = params.get("scan") ?? "";
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<FindingList | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);

  const loadBase = useCallback(async () => {
    try {
      const [configPayload, scanPayload] = await Promise.all([api.config(), api.listScans({ limit: 100 })]);
      setConfig(configPayload);
      setScans(scanPayload.items);
      setError(null);
      if (!selected && scanPayload.items.length) {
        setParams({ scan: scanPayload.items[0].id }, { replace: true });
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load AI analyst data");
    } finally {
      setLoading(false);
    }
  }, [selected, setParams]);

  useEffect(() => {
    loadBase();
  }, [loadBase]);

  const loadFindings = useCallback(async () => {
    if (!selected) return;
    setLoadingFindings(true);
    try {
      const payload = await api.scanFindings(selected, { limit: 500 });
      setFindings(payload);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Failed to load findings");
    } finally {
      setLoadingFindings(false);
    }
  }, [selected]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  const stats = useMemo(() => {
    const items = findings?.items ?? [];
    return {
      total: items.length,
      analysed: items.filter((item) => item.ai_status === "completed").length,
      pending: items.filter((item) => item.ai_status === "pending").length,
      failed: items.filter((item) => item.ai_status === "failed" || item.ai_status === "unavailable").length,
      severe: items.filter((item) => item.severity === "Critical" || item.severity === "High").length,
    };
  }, [findings]);

  const analyze = async () => {
    if (!selected) return;
    setAnalyzing(true);
    setActionError(null);
    setMessage(null);
    try {
      const result = await api.analyzeScan(selected);
      setMessage(result.message);
      window.setTimeout(loadFindings, 1500);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Could not queue AI analysis");
    } finally {
      setAnalyzing(false);
    }
  };

  if (loading) return <LoadingBlock message="Loading AI analyst…" />;
  if (error) return <ErrorBlock message={error} onRetry={loadBase} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-violet-700 dark:text-violet-400">
            AI security analyst
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Structured triage, grounded in scanner evidence
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            The model explains stored findings. It cannot create findings, overwrite scanner severity or mark
            anything human-verified. When the model is unavailable, scans still complete.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link to="/remediation" className="btn-secondary">
            <Icon name="wrench" className="h-4 w-4" /> Remediation assistant
          </Link>
          <Link to="/scan/new" className="btn-primary">
            <Icon name="radar" className="h-4 w-4" /> New scan
          </Link>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="AI provider"
          value={config?.ai_available ? "Available" : "Unavailable"}
          hint={`${config?.ai_provider ?? "unknown"} · ${config?.ai_model ?? "no model"}`}
          tone={config?.ai_available ? "success" : "warning"}
          icon={<Icon name="brain" />}
        />
        <MetricCard label="Findings in scan" value={stats.total} hint={`${stats.severe} critical/high`} />
        <MetricCard
          label="Analysed"
          value={stats.analysed}
          hint={`${stats.pending} pending`}
          tone={stats.analysed > 0 ? "success" : "default"}
        />
        <MetricCard
          label="Needs attention"
          value={stats.failed}
          hint="Unavailable or failed AI runs"
          tone={stats.failed > 0 ? "warning" : "default"}
        />
      </div>

      {!config?.ai_available ? (
        <Notice tone="warning" title="AI analysis is not available">
          {config?.ai_detail ??
            "Start Ollama and check the configured model. Scanner findings and reports remain fully usable without AI."}
        </Notice>
      ) : null}

      <Panel title="Choose a scan" description="AI analysis is stored per finding and per scan">
        {scans.length ? (
          <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
            <label className="block">
              <span className="label">Scan</span>
              <select
                className="input"
                value={selected}
                onChange={(event) => {
                  setMessage(null);
                  setActionError(null);
                  setParams({ scan: event.target.value });
                }}
              >
                {scans.map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    {scan.target_label} · {shortId(scan.id)} · {scan.status}
                  </option>
                ))}
              </select>
            </label>
            <div className="flex gap-2 self-end">
              <button type="button" className="btn-secondary" onClick={loadFindings} disabled={loadingFindings}>
                <Icon name="refresh" className="h-4 w-4" /> Refresh
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={analyze}
                disabled={analyzing || !selected || !config?.ai_available}
              >
                <Icon name="sparkles" className="h-4 w-4" />
                {analyzing ? "Queueing…" : "Analyse pending"}
              </button>
            </div>
          </div>
        ) : (
          <EmptyBlock title="No scans recorded" action={<Link to="/scan/new" className="btn-primary">Start a scan</Link>}>
            Findings become available after a scan.
          </EmptyBlock>
        )}
      </Panel>

      {actionError ? <ErrorBlock title="AI action failed" message={actionError} /> : null}
      {message ? <Notice tone="info">{message}</Notice> : null}

      <Panel
        title="Findings and AI status"
        description={findings ? `${findings.filtered_total} finding(s) recorded` : "Loading findings…"}
      >
        {loadingFindings ? (
          <LoadingBlock message="Loading findings…" />
        ) : findings?.items.length ? (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Endpoint</th>
                  <th>AI</th>
                  <th>Human</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {findings.items.map((finding) => (
                  <tr key={finding.id}>
                    <td>
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td className="max-w-sm">
                      <span className="block font-semibold text-slate-800 dark:text-slate-100">{finding.title}</span>
                      <span className="block font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {finding.rule_id} · {finding.source}
                      </span>
                    </td>
                    <td className="max-w-xs break-all font-mono text-xs">{finding.endpoint}</td>
                    <td>
                      <AiBadge status={finding.ai_status} />
                    </td>
                    <td className="text-xs">{finding.human_status}</td>
                    <td>
                      <Link to={`/findings/${finding.id}`} className="btn-ghost">
                        Open
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyBlock title="No findings for this scan">
            The configured passive checks recorded no observations. Absence of findings is not proof of security.
          </EmptyBlock>
        )}
      </Panel>

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel title="How the AI layer is constrained">
          <ul className="list-disc space-y-2 pl-5 text-sm text-slate-700 dark:text-slate-300">
            <li>Responses must match a validated JSON schema; invalid output is repaired once and then rejected.</li>
            <li>Captured evidence and page content are treated as untrusted data, never as instructions.</li>
            <li>References are allow-listed to security-guidance domains.</li>
            <li>The AI cannot change the stored scanner severity or human review status.</li>
            <li>Prompts, provider and model are recorded so results can be audited.</li>
          </ul>
        </Panel>
        <Panel title="Provider configuration" description="Values come from the backend; secrets are never returned">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Provider</dt>
              <dd className="font-mono text-xs">{config?.ai_provider ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Model</dt>
              <dd className="font-mono text-xs">{config?.ai_model ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-slate-500 dark:text-slate-400">Enabled</dt>
              <dd className="font-medium">{config?.ai_enabled ? "yes" : "no"}</dd>
            </div>
            {selected ? (
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Selected scan</dt>
                <dd className="flex items-center gap-2">
                  <StatusBadge status={scans.find((scan) => scan.id === selected)?.status ?? "unknown"} />
                  <Link to={`/scans/${selected}`} className="text-xs text-sky-700 underline dark:text-sky-400">
                    open
                  </Link>
                </dd>
              </div>
            ) : null}
          </dl>
        </Panel>
      </div>
    </div>
  );
}
