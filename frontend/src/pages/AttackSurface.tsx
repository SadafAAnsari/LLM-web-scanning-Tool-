import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import clsx from "clsx";
import { api } from "../lib/api";
import type { AttackSurface as AttackSurfaceData, Scan } from "../lib/types";
import { shortId } from "../lib/format";
import {
  EmptyBlock,
  ErrorBlock,
  Icon,
  LoadingBlock,
  MetricCard,
  Notice,
  Panel,
  StatusBadge,
} from "../components/ui";

const KIND_LABEL: Record<string, string> = {
  page: "Page",
  api: "API",
  graphql: "GraphQL",
  form: "Form",
  script: "Script",
  file: "File",
};

export default function AttackSurface() {
  const [params, setParams] = useSearchParams();
  const selected = params.get("scan") ?? "";
  const [scans, setScans] = useState<Scan[]>([]);
  const [data, setData] = useState<AttackSurfaceData | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingSurface, setLoadingSurface] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [surfaceError, setSurfaceError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");

  const loadScans = useCallback(async () => {
    try {
      const payload = await api.listScans({ limit: 100 });
      setScans(payload.items);
      setError(null);
      if (!selected && payload.items.length) {
        setParams({ scan: payload.items[0].id }, { replace: true });
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load scans");
    } finally {
      setLoading(false);
    }
  }, [selected, setParams]);

  useEffect(() => {
    loadScans();
  }, [loadScans]);

  useEffect(() => {
    if (!selected) return;
    let active = true;
    setLoadingSurface(true);
    setSurfaceError(null);
    api
      .scanResources(selected)
      .then((payload) => {
        if (active) setData(payload);
      })
      .catch((cause: unknown) => {
        if (active) {
          setData(null);
          setSurfaceError(cause instanceof Error ? cause.message : "Failed to load attack surface");
        }
      })
      .finally(() => {
        if (active) setLoadingSurface(false);
      });
    return () => {
      active = false;
    };
  }, [selected]);

  const filtered = useMemo(() => {
    const rows = data?.items ?? [];
    const needle = query.trim().toLowerCase();
    return rows.filter((item) => {
      if (kind && item.kind !== kind) return false;
      if (!needle) return true;
      return (
        item.url.toLowerCase().includes(needle) ||
        item.source.toLowerCase().includes(needle) ||
        item.parameters.some((parameter) => parameter.toLowerCase().includes(needle))
      );
    });
  }, [data, kind, query]);

  const kinds = useMemo(() => {
    const counts = new Map<string, number>();
    (data?.items ?? []).forEach((item) => counts.set(item.kind, (counts.get(item.kind) ?? 0) + 1));
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [data]);

  if (loading) return <LoadingBlock message="Loading discovered resources…" />;
  if (error) return <ErrorBlock message={error} onRetry={loadScans} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-sky-700 dark:text-sky-400">
            Attack surface intelligence
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Passive discovery, never exploitation
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Links, forms, parameters, scripts, API descriptions and technology fingerprints observed during the
            authorised crawl. Untested resources are not proven safe — they simply were not individually requested.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" onClick={loadScans}>
            <Icon name="refresh" className="h-4 w-4" /> Refresh
          </button>
          <Link to="/scan/new" className="btn-primary">
            <Icon name="radar" className="h-4 w-4" /> New scan
          </Link>
        </div>
      </div>

      <Panel title="Choose a scan" description="Reconnaissance is stored per scan">
        {scans.length ? (
          <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
            <label className="block">
              <span className="label">Scan</span>
              <select
                className="input"
                value={selected}
                onChange={(event) => setParams({ scan: event.target.value })}
              >
                {scans.map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    {scan.target_label} · {shortId(scan.id)} · {scan.status}
                  </option>
                ))}
              </select>
            </label>
            {selected ? (
              <Link to={`/scans/${selected}`} className="btn-secondary self-end">
                Open scan
              </Link>
            ) : null}
          </div>
        ) : (
          <EmptyBlock title="No scans recorded" action={<Link to="/scan/new" className="btn-primary">Start a scan</Link>}>
            The attack surface appears after an authorised scan completes.
          </EmptyBlock>
        )}
      </Panel>

      {surfaceError ? <ErrorBlock title="Attack surface unavailable" message={surfaceError} /> : null}

      {loadingSurface ? (
        <LoadingBlock message="Loading attack surface…" />
      ) : data ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Discovered resources"
              value={data.summary.total_resources ?? data.items.length}
              hint={`${data.summary.pages_fetched ?? 0} pages fetched`}
              icon={<Icon name="surface" />}
            />
            <MetricCard
              label="Endpoints"
              value={data.summary.total_endpoints ?? 0}
              hint={`${data.summary.api_endpoints ?? 0} API / GraphQL`}
              tone="info"
              icon={<Icon name="plug" />}
            />
            <MetricCard
              label="Parameters observed"
              value={data.summary.total_parameters ?? 0}
              hint={`${data.summary.total_forms ?? 0} HTML form(s)`}
              icon={<Icon name="search" />}
            />
            <MetricCard
              label="Authentication signals"
              value={data.summary.auth_required ?? 0}
              hint={`${data.summary.sensitive ?? 0} potentially sensitive`}
              tone={(data.summary.auth_required ?? 0) > 0 ? "warning" : "default"}
              icon={<Icon name="shield" />}
            />
          </div>

          <Notice tone="info" title="How to read this page">
            Discovery is bounded and passive. “Tested by deterministic checks” means the configured Python checks
            issued a dedicated request to that path. Everything else is evidence of reachable surface, not a
            vulnerability finding.
          </Notice>

          <div className="grid gap-6 lg:grid-cols-3">
            <Panel title="Technology fingerprints" description="Inferred from headers, cookies and page content">
              {data.technologies.length ? (
                <ul className="space-y-3">
                  {data.technologies.map((tech) => (
                    <li key={`${tech.name}-${tech.category}`} className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-sm font-semibold text-slate-800 dark:text-slate-100">{tech.name}</p>
                        <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                          {Math.round(tech.confidence * 100)}% confidence
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                        {tech.category} · {tech.evidence}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-slate-500 dark:text-slate-400">No technology fingerprints were recorded.</p>
              )}
            </Panel>

            <Panel title="Resource kinds" description="Grouped from the stored discoveries" className="lg:col-span-2">
              <div className="flex flex-wrap gap-2">
                {kinds.length ? (
                  kinds.map(([name, count]) => (
                    <button
                      key={name}
                      type="button"
                      className={clsx(
                        "chip transition",
                        kind === name
                          ? "bg-sky-600 text-white ring-sky-600"
                          : "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
                      )}
                      onClick={() => setKind(kind === name ? "" : name)}
                    >
                      {KIND_LABEL[name] ?? name} ({count})
                    </button>
                  ))
                ) : (
                  <p className="text-sm text-slate-500 dark:text-slate-400">No resources stored.</p>
                )}
              </div>
              <div className="mt-4 grid gap-4 sm:grid-cols-2">
                <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                  <p className="section-label">Tested</p>
                  <p className="mt-1 text-xl font-bold text-emerald-600 dark:text-emerald-400">
                    {data.summary.tested ?? 0}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                  <p className="section-label">Not individually tested</p>
                  <p className="mt-1 text-xl font-bold text-amber-600 dark:text-amber-400">
                    {data.summary.untested ?? 0}
                  </p>
                </div>
              </div>
            </Panel>
          </div>

          <Panel
            title="Discovered resources"
            description={`${filtered.length} of ${data.items.length} row(s) shown`}
            actions={
              <div className="flex flex-wrap gap-2">
                <input
                  type="search"
                  className="input max-w-xs"
                  placeholder="Filter URL, parameter or source"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  aria-label="Filter resources"
                />
                <select
                  className="input max-w-[10rem]"
                  value={kind}
                  onChange={(event) => setKind(event.target.value)}
                  aria-label="Filter by kind"
                >
                  <option value="">All kinds</option>
                  {kinds.map(([name]) => (
                    <option key={name} value={name}>
                      {KIND_LABEL[name] ?? name}
                    </option>
                  ))}
                </select>
              </div>
            }
          >
            {filtered.length ? (
              <div className="overflow-x-auto">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Method</th>
                      <th>Resource</th>
                      <th>Kind</th>
                      <th>Source</th>
                      <th>Status</th>
                      <th>Signals</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((item) => (
                      <tr key={item.id}>
                        <td className="font-mono text-xs">{item.method}</td>
                        <td className="max-w-xl">
                          <span className="block break-all font-mono text-xs text-slate-800 dark:text-slate-100">
                            {item.url}
                          </span>
                          {item.parameters.length ? (
                            <span className="mt-1 block text-[11px] text-slate-500 dark:text-slate-400">
                              Parameters: {item.parameters.join(", ")}
                            </span>
                          ) : null}
                          {item.notes ? (
                            <span className="mt-1 block text-[11px] text-slate-500 dark:text-slate-400">
                              {item.notes}
                            </span>
                          ) : null}
                        </td>
                        <td>
                          <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                            {KIND_LABEL[item.kind] ?? item.kind}
                          </span>
                        </td>
                        <td className="text-xs">{item.source}</td>
                        <td className="font-mono text-xs">{item.status_code ?? "—"}</td>
                        <td>
                          <div className="flex flex-wrap gap-1">
                            {item.auth_required ? (
                              <span className="chip bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300">
                                auth
                              </span>
                            ) : null}
                            {item.sensitive ? (
                              <span className="chip bg-red-500/10 text-red-700 ring-red-500/30 dark:text-red-300">
                                sensitive path
                              </span>
                            ) : null}
                            {item.tested ? (
                              <span className="chip bg-emerald-500/10 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300">
                                tested
                              </span>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyBlock title="No matching resources">
                Adjust the filter, or note that reconnaissance may be disabled or unsupported for this target.
              </EmptyBlock>
            )}
          </Panel>

          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={data.status} />
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Target: <span className="font-mono">{data.target}</span>
            </span>
            <Link to={`/scans/${data.scan_id}`} className="btn-secondary ml-auto">
              Back to scan
            </Link>
            <Link to={`/reports?scan=${data.scan_id}`} className="btn-secondary">
              Reports
            </Link>
          </div>
        </>
      ) : selected ? (
        <EmptyBlock title="No attack-surface data">
          Reconnaissance may have been disabled, failed, or the scan has not reached that stage.
        </EmptyBlock>
      ) : null}
    </div>
  );
}
