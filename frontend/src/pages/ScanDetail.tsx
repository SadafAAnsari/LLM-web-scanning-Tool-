import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import clsx from "clsx";
import { api } from "../lib/api";
import type { FindingList, Scan, Severity } from "../lib/types";
import { duration, formatDate, SEVERITY_ORDER, shortId } from "../lib/format";
import FindingsTable from "../components/FindingsTable";
import PdfDownloadButton from "../components/PdfDownloadButton";
import ShareReport from "../components/ShareReport";
import {
  AiBadge,
  EmptyBlock,
  ErrorBlock,
  Icon,
  KeyValue,
  LoadingBlock,
  Notice,
  Panel,
  ProgressBar,
  SeverityBadge,
  StatusBadge,
} from "../components/ui";

const ACTIVE = new Set(["queued", "running"]);

export default function ScanDetail() {
  const { scanId = "" } = useParams();
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<FindingList | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);

  const [severities, setSeverities] = useState<Severity[]>([]);
  const [source, setSource] = useState("");
  const [verification, setVerification] = useState("");
  const [query, setQuery] = useState("");

  const loadScan = useCallback(async () => {
    try {
      const payload = await api.getScan(scanId);
      setScan(payload);
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load the scan");
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  const loadFindings = useCallback(async () => {
    try {
      const payload = await api.scanFindings(scanId, {
        severity: severities.length ? severities : undefined,
        source: source || undefined,
        verification: verification || undefined,
        q: query || undefined,
        sort: "severity",
      });
      setFindings(payload);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Failed to load findings");
    }
  }, [scanId, severities, source, verification, query]);

  useEffect(() => {
    loadScan();
  }, [loadScan]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  // Poll while the scan is active; also refresh findings when it completes so
  // the table reflects the newly stored rows.
  useEffect(() => {
    if (!scan || !ACTIVE.has(scan.status)) return;
    const timer = window.setInterval(async () => {
      await loadScan();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [scan, loadScan]);

  useEffect(() => {
    if (scan && !ACTIVE.has(scan.status)) {
      loadFindings();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scan?.status]);

  const cancel = async () => {
    setCancelling(true);
    setActionError(null);
    try {
      const updated = await api.cancelScan(scanId);
      setScan(updated);
      setActionMessage("Cancellation requested. The worker stops at the next checkpoint.");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Could not cancel the scan");
    } finally {
      setCancelling(false);
    }
  };

  const analyzePending = async () => {
    setAnalyzing(true);
    setActionError(null);
    setActionMessage(null);
    try {
      const result = await api.analyzeScan(scanId);
      setActionMessage(result.message);
      window.setTimeout(() => {
        loadFindings();
        loadScan();
      }, 1500);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Could not queue AI analysis");
    } finally {
      setAnalyzing(false);
    }
  };

  const toggleSeverity = (severity: Severity) => {
    setSeverities((current) =>
      current.includes(severity) ? current.filter((item) => item !== severity) : [...current, severity],
    );
  };

  const isActive = scan ? ACTIVE.has(scan.status) : false;
  const hasPendingAi = useMemo(
    () => (findings?.items ?? []).some((finding) => finding.ai_status === "pending"),
    [findings],
  );

  if (loading) return <LoadingBlock message="Loading scan…" />;
  if (error) return <ErrorBlock message={error} onRetry={loadScan} />;
  if (!scan) return <ErrorBlock message="Scan not found" />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="font-mono text-xs text-slate-500 dark:text-slate-400">Scan {scan.id}</p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            {scan.target_label}
          </h2>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <StatusBadge status={scan.status} />
            <AiBadge status={scan.ai_status} />
            <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
              {scan.mode}
            </span>
            <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
              {scan.target_kind === "custom" ? "custom target" : "bundled lab"}
            </span>
            {scan.target_kind === "custom" ? (
              <span className="chip bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300">
                {scan.authorization_confirmed ? "authorisation confirmed" : "authorisation not recorded"}
              </span>
            ) : null}
            <span className="text-xs text-slate-500 dark:text-slate-400">{formatDate(scan.created_at)}</span>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <a
            href={api.reportUrl(scan.id, "html")}
            target="_blank"
            rel="noreferrer"
            className="btn-secondary"
          >
            <Icon name="external" className="h-4 w-4" /> HTML report
          </a>
          <PdfDownloadButton
            scanId={scan.id}
            label="PDF"
            onResult={({ ok, message }) => {
              if (ok) {
                setActionError(null);
                setActionMessage(message);
              } else {
                setActionMessage(null);
                setActionError(message);
              }
            }}
          />
          <Link to={`/attack-surface?scan=${scan.id}`} className="btn-secondary">
            <Icon name="surface" className="h-4 w-4" /> Attack surface
          </Link>
          {isActive ? (
            <button type="button" className="btn-danger" onClick={cancel} disabled={cancelling}>
              {cancelling ? "Cancelling…" : "Cancel scan"}
            </button>
          ) : null}
        </div>
      </div>

      {actionError ? <ErrorBlock title="Action failed" message={actionError} /> : null}
      {actionMessage ? <Notice tone="info">{actionMessage}</Notice> : null}

      {scan.status === "completed" ? <ShareReport scan={scan} /> : null}

      <Panel title="Progress" description="Live status reported by the scan worker">
        <div className="space-y-4">
          <ProgressBar value={scan.progress} stage={scan.stage} />
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
              <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Duration
              </p>
              <p className="mt-1 text-lg font-bold tabular-nums text-slate-800 dark:text-slate-100">
                {duration(scan.started_at, scan.finished_at ?? null)}
              </p>
            </div>
            <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
              <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Unique findings
              </p>
              <p className="mt-1 text-lg font-bold tabular-nums text-slate-800 dark:text-slate-100">
                {scan.findings_total}
              </p>
            </div>
            <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
              <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Started
              </p>
              <p className="mt-1 text-sm font-medium text-slate-800 dark:text-slate-100">
                {formatDate(scan.started_at)}
              </p>
            </div>
            <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
              <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Finished
              </p>
              <p className="mt-1 text-sm font-medium text-slate-800 dark:text-slate-100">
                {formatDate(scan.finished_at)}
              </p>
            </div>
          </div>
          {scan.error_message ? (
            <Notice tone="danger" title="Scan error">
              {scan.error_message}
            </Notice>
          ) : null}
          {scan.warning_message ? (
            <Notice tone="warning" title="Warnings">
              {scan.warning_message}
            </Notice>
          ) : null}
        </div>
      </Panel>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel title="Severity distribution" description="Original scanner ratings">
          <ul className="space-y-2">
            {SEVERITY_ORDER.map((severity) => {
              const key = severity.toLowerCase() as
                | "critical"
                | "high"
                | "medium"
                | "low"
                | "informational";
              return (
                <li key={severity} className="flex items-center justify-between gap-3">
                  <SeverityBadge severity={severity} />
                  <span className="font-mono text-sm tabular-nums text-slate-700 dark:text-slate-200">
                    {scan.severity_counts[key]}
                  </span>
                </li>
              );
            })}
          </ul>
        </Panel>

        <Panel
          title="Scan configuration"
          description="Recorded at creation time and reproduced in the report"
          className="lg:col-span-2"
        >
          <dl>
            <KeyValue label="Target (display)">{scan.target_url}</KeyValue>
            <KeyValue label="Target kind">
              {scan.target_kind === "custom" ? "User-supplied authorised website" : "Bundled lab"}
            </KeyValue>
            <KeyValue label="Authorisation">
              {scan.authorization_confirmed
                ? "Operator attested full authorisation before the scan was queued"
                : "No authorisation attestation recorded"}
            </KeyValue>
            <KeyValue label="Mode">{scan.mode}</KeyValue>
            <KeyValue label="Depth">
              {scan.depth === "deep" ? "Deep discovery" : "Standard"}
            </KeyValue>
            <KeyValue label="AI model">{scan.ai_model ?? "not used"}</KeyValue>
            <KeyValue label="Scan ID">
              <span className="font-mono text-xs">{scan.id}</span>
            </KeyValue>
            <KeyValue label="Short id">{shortId(scan.id)}</KeyValue>
          </dl>
        </Panel>
      </div>

      <Panel
        title="Findings"
        description={
          findings
            ? `${findings.filtered_total} of ${findings.total} finding(s) match the filters`
            : "Loading findings…"
        }
        actions={
          <>
            <button type="button" className="btn-secondary" onClick={loadFindings}>
              <Icon name="refresh" className="h-4 w-4" /> Refresh
            </button>
            <button
              type="button"
              className="btn-primary"
              onClick={analyzePending}
              disabled={analyzing || !hasPendingAi}
              title={
                hasPendingAi
                  ? "Queue AI analysis for up to 10 findings without one"
                  : "Every visible finding already has an AI result"
              }
            >
              <Icon name="sparkles" className="h-4 w-4" />
              {analyzing ? "Queueing…" : "AI analyse pending"}
            </button>
          </>
        }
      >
        <div className="mb-5 space-y-3">
          <div>
            <span className="label">Severity</span>
            <div className="flex flex-wrap gap-2">
              {SEVERITY_ORDER.map((severity) => (
                <button
                  key={severity}
                  type="button"
                  onClick={() => toggleSeverity(severity)}
                  className={clsx(
                    "chip transition",
                    severities.includes(severity)
                      ? "bg-sky-600 text-white ring-sky-600"
                      : "bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300",
                  )}
                  aria-pressed={severities.includes(severity)}
                >
                  {severity}
                </button>
              ))}
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label className="label" htmlFor="scan-source">
                Source
              </label>
              <select
                id="scan-source"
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
              <label className="label" htmlFor="scan-verification">
                Human review
              </label>
              <select
                id="scan-verification"
                className="input"
                value={verification}
                onChange={(event) => setVerification(event.target.value)}
              >
                <option value="">Any status</option>
                <option value="unreviewed">Unreviewed</option>
                <option value="confirmed">Confirmed</option>
                <option value="false_positive">False positive</option>
                <option value="accepted_risk">Accepted risk</option>
              </select>
            </div>
            <div>
              <label className="label" htmlFor="scan-query">
                Search
              </label>
              <input
                id="scan-query"
                type="search"
                className="input"
                placeholder="Title, rule, endpoint, evidence"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
            </div>
          </div>
        </div>

        {findings ? (
          <FindingsTable
            items={findings.items}
            emptyTitle="No findings match"
            emptyMessage="Adjust the filters, or acknowledge that this passive scan recorded no matching observation. Absence of findings is not proof of security."
          />
        ) : (
          <EmptyBlock title="Loading findings…" />
        )}
      </Panel>

      <div className="flex flex-wrap gap-2">
        <Link to="/scans" className="btn-secondary">
          Back to scan history
        </Link>
        <Link to={`/findings?scan=${scan.id}`} className="btn-secondary">
          Open in findings explorer
        </Link>
      </div>
    </div>
  );
}
