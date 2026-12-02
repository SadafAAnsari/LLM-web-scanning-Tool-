import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import clsx from "clsx";
import { api } from "../lib/api";
import type { FindingFilters, FindingList, Severity } from "../lib/types";
import { formatDate, SEVERITY_ORDER } from "../lib/format";
import FindingsTable from "../components/FindingsTable";
import { EmptyBlock, ErrorBlock, Icon, LoadingBlock, Notice, Panel } from "../components/ui";

export default function FindingsExplorer() {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialScan = searchParams.get("scan") ?? "";

  const [filters, setFilters] = useState<FindingFilters | null>(null);
  const [data, setData] = useState<FindingList | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [scanId, setScanId] = useState(initialScan);
  const [severities, setSeverities] = useState<Severity[]>([]);
  const [category, setCategory] = useState("");
  const [source, setSource] = useState("");
  const [verification, setVerification] = useState("");
  const [aiStatus, setAiStatus] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<"severity" | "created" | "title">("severity");

  useEffect(() => {
    api
      .filters()
      .then(setFilters)
      .catch(() => setFilters(null));
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const payload = await api.listFindings({
        scan_id: scanId || undefined,
        severity: severities.length ? severities : undefined,
        category: category || undefined,
        source: source || undefined,
        verification: verification || undefined,
        ai_status: aiStatus || undefined,
        endpoint: endpoint || undefined,
        q: query || undefined,
        sort,
        limit: 300,
      });
      setData(payload);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load findings");
    } finally {
      setLoading(false);
    }
  }, [scanId, severities, category, source, verification, aiStatus, endpoint, query, sort]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    const next = new URLSearchParams(searchParams);
    if (scanId) next.set("scan", scanId);
    else next.delete("scan");
    setSearchParams(next, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId]);

  const reset = () => {
    setScanId("");
    setSeverities([]);
    setCategory("");
    setSource("");
    setVerification("");
    setAiStatus("");
    setEndpoint("");
    setQuery("");
    setSort("severity");
  };

  const toggleSeverity = (severity: Severity) =>
    setSeverities((current) =>
      current.includes(severity) ? current.filter((item) => item !== severity) : [...current, severity],
    );

  const activeFilterCount =
    severities.length + (scanId ? 1 : 0) + (category ? 1 : 0) + (source ? 1 : 0) + (verification ? 1 : 0) +
    (aiStatus ? 1 : 0) + (endpoint ? 1 : 0) + (query ? 1 : 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Findings explorer</h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Every row is a scanner-produced observation. AI analysis and human review are tracked as separate
            layers and never overwrite the original scanner severity.
          </p>
        </div>
        <div className="flex gap-2">
          <button type="button" className="btn-secondary" onClick={load}>
            <Icon name="refresh" className="h-4 w-4" /> Refresh
          </button>
          <Link to="/scan/new" className="btn-primary">
            <Icon name="radar" className="h-4 w-4" /> New scan
          </Link>
        </div>
      </div>

      <Panel title="Filters" description={`${activeFilterCount} active filter(s)`}>
        <div className="space-y-4">
          <div>
            <span className="label">Scanner severity</span>
            <div className="flex flex-wrap gap-2">
              {SEVERITY_ORDER.map((severity) => (
                <button
                  key={severity}
                  type="button"
                  onClick={() => toggleSeverity(severity)}
                  aria-pressed={severities.includes(severity)}
                  className={clsx(
                    "chip transition",
                    severities.includes(severity)
                      ? "bg-sky-600 text-white ring-sky-600"
                      : "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
                  )}
                >
                  {severity}
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label className="label" htmlFor="filter-scan">
                Scan
              </label>
              <select
                id="filter-scan"
                className="input"
                value={scanId}
                onChange={(event) => setScanId(event.target.value)}
              >
                <option value="">All scans</option>
                {(filters?.scans ?? []).map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    {scan.created_at
                      ? `${scan.label} · ${formatDate(scan.created_at)} · ${scan.status}`
                      : `${scan.label} · ${scan.status}`}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="filter-category">
                Category
              </label>
              <select
                id="filter-category"
                className="input"
                value={category}
                onChange={(event) => setCategory(event.target.value)}
              >
                <option value="">All categories</option>
                {(filters?.categories ?? []).map((entry) => (
                  <option key={entry} value={entry}>
                    {entry}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="filter-source">
                Scanner source
              </label>
              <select
                id="filter-source"
                className="input"
                value={source}
                onChange={(event) => setSource(event.target.value)}
              >
                <option value="">All sources</option>
                <option value="zap">OWASP ZAP</option>
                <option value="python">Python checks</option>
              </select>
            </div>
            <div>
              <label className="label" htmlFor="filter-verification">
                Human review
              </label>
              <select
                id="filter-verification"
                className="input"
                value={verification}
                onChange={(event) => setVerification(event.target.value)}
              >
                <option value="">Any status</option>
                {(filters?.verification_statuses ?? [
                  "unreviewed",
                  "confirmed",
                  "false_positive",
                  "accepted_risk",
                ]).map((entry) => (
                  <option key={entry} value={entry}>
                    {entry.replace("_", " ")}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="filter-ai">
                AI status
              </label>
              <select
                id="filter-ai"
                className="input"
                value={aiStatus}
                onChange={(event) => setAiStatus(event.target.value)}
              >
                <option value="">Any status</option>
                {(filters?.ai_statuses ?? [
                  "pending",
                  "completed",
                  "partial",
                  "failed",
                  "unavailable",
                  "disabled",
                  "skipped",
                ]).map((entry) => (
                  <option key={entry} value={entry}>
                    {entry}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="filter-endpoint">
                Endpoint contains
              </label>
              <input
                id="filter-endpoint"
                className="input"
                placeholder="/rest/products"
                value={endpoint}
                onChange={(event) => setEndpoint(event.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="filter-query">
                Search
              </label>
              <input
                id="filter-query"
                type="search"
                className="input"
                placeholder="Title, rule id, evidence"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="filter-sort">
                Sort by
              </label>
              <select
                id="filter-sort"
                className="input"
                value={sort}
                onChange={(event) => setSort(event.target.value as typeof sort)}
              >
                <option value="severity">Severity</option>
                <option value="created">Newest</option>
                <option value="title">Title</option>
              </select>
            </div>
          </div>

          <div className="flex justify-end">
            <button type="button" className="btn-ghost" onClick={reset}>
              Clear filters
            </button>
          </div>
        </div>
      </Panel>

      {error ? <ErrorBlock message={error} onRetry={load} /> : null}
      {loading && !data ? <LoadingBlock message="Loading findings…" /> : null}

      {data ? (
        <Panel
          title={`${data.filtered_total} finding${data.filtered_total === 1 ? "" : "s"}`}
          description={`${data.total} stored finding(s) in the selected scope`}
        >
          <FindingsTable items={data.items} showScan />
          <Notice tone="warning">
            A finding is a scanner observation, not a confirmed vulnerability. Missing or repeated alerts are not
            proof of security or exploitation. Review the evidence and record a human decision on each finding.
          </Notice>
        </Panel>
      ) : null}

      {!data && !loading && !error ? (
        <EmptyBlock title="No findings yet">Run an authorised Juice Shop scan to populate the explorer.</EmptyBlock>
      ) : null}
    </div>
  );
}
