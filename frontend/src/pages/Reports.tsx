import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../lib/api";
import type { Scan, ScanComparison } from "../lib/types";
import { formatDate, shortId } from "../lib/format";
import ShareReport from "../components/ShareReport";
import PdfDownloadButton from "../components/PdfDownloadButton";
import {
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

export default function Reports() {
  const [params, setParams] = useSearchParams();
  const selected = params.get("scan") ?? "";
  const [scans, setScans] = useState<Scan[]>([]);
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingComparison, setLoadingComparison] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [comparisonError, setComparisonError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloadMessage, setDownloadMessage] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    try {
      const payload = await api.listScans({ limit: 100 });
      const completed = payload.items.filter((scan) => scan.status === "completed");
      setScans(completed);
      setError(null);
      if (!selected && completed.length) {
        setParams({ scan: completed[0].id }, { replace: true });
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load reports");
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
    setLoadingComparison(true);
    setComparisonError(null);
    api
      .scanComparison(selected)
      .then((payload) => {
        if (active) setComparison(payload);
      })
      .catch((cause: unknown) => {
        if (active) {
          setComparison(null);
          setComparisonError(cause instanceof Error ? cause.message : "Failed to build comparison");
        }
      })
      .finally(() => {
        if (active) setLoadingComparison(false);
      });
    return () => {
      active = false;
    };
  }, [selected]);

  if (loading) return <LoadingBlock message="Loading reports…" />;
  if (error) return <ErrorBlock message={error} onRetry={loadScans} />;

  const scan = scans.find((item) => item.id === selected);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-sky-700 dark:text-sky-400">
            Reporting engine
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Professional HTML and PDF assessment reports
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Reports are generated deterministically from stored data. They include authorisation, scope, methodology,
            technology fingerprints, attack surface, OWASP mapping, evidence, AI advice and limitations.
          </p>
        </div>
        <Link to="/scan/new" className="btn-primary">
          <Icon name="radar" className="h-4 w-4" /> New scan
        </Link>
      </div>

      <Panel title="Choose a completed scan" description="Only completed scans can be reported">
        {scans.length ? (
          <div className="grid gap-3 sm:grid-cols-[1fr_auto_auto]">
            <label className="block">
              <span className="label">Scan</span>
              <select className="input" value={selected} onChange={(event) => setParams({ scan: event.target.value })}>
                {scans.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.target_label} · {shortId(item.id)} · {formatDate(item.finished_at ?? item.created_at)}
                  </option>
                ))}
              </select>
            </label>
            {selected ? (
              <>
                <a
                  href={api.reportUrl(selected, "html")}
                  target="_blank"
                  rel="noreferrer"
                  className="btn-secondary self-end"
                >
                  <Icon name="external" className="h-4 w-4" /> Open HTML
                </a>
                <PdfDownloadButton
                  scanId={selected}
                  className="btn-secondary self-end"
                  onResult={({ ok, message }) => {
                    if (ok) {
                      setDownloadError(null);
                      setDownloadMessage(message);
                    } else {
                      setDownloadMessage(null);
                      setDownloadError(message);
                    }
                  }}
                />
              </>
            ) : null}
          </div>
        ) : (
          <EmptyBlock title="No completed scans" action={<Link to="/scan/new" className="btn-primary">Start a scan</Link>}>
            A report becomes available when a scan completes.
          </EmptyBlock>
        )}
      </Panel>

      {downloadError ? (
        <ErrorBlock title="PDF download failed" message={downloadError} />
      ) : null}
      {downloadMessage ? <Notice tone="info">{downloadMessage}</Notice> : null}

      {scan ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard label="Findings" value={scan.findings_total} hint={`${scan.severity_counts.critical} critical · ${scan.severity_counts.high} high`} />
            <MetricCard
              label="New since previous"
              value={comparison?.new_count ?? "—"}
              hint={comparison?.previous_scan_id ? `vs ${shortId(comparison.previous_scan_id)}` : "No previous scan"}
              tone={(comparison?.new_count ?? 0) > 0 ? "danger" : "default"}
            />
            <MetricCard
              label="Resolved since previous"
              value={comparison?.resolved_count ?? "—"}
              hint={comparison?.previous_scan_id ? "Stable finding identity" : "No previous scan"}
              tone={(comparison?.resolved_count ?? 0) > 0 ? "success" : "default"}
            />
            <MetricCard
              label="Posture delta"
              value={
                comparison?.posture_delta === null || comparison?.posture_delta === undefined
                  ? "—"
                  : `${comparison.posture_delta > 0 ? "+" : ""}${comparison.posture_delta}`
              }
              hint="Score change, not a certification"
              tone={
                comparison?.posture_delta === null || comparison?.posture_delta === undefined
                  ? "default"
                  : comparison.posture_delta >= 0
                    ? "success"
                    : "danger"
              }
            />
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            <Panel title="Report bundle" description="Generated from this scan's stored evidence" className="lg:col-span-2">
              <ul className="grid gap-3 sm:grid-cols-2">
                {[
                  ["Executive summary", "Findings, severity mix, posture and human-review status"],
                  ["Scope and authorisation", "Target, path prefix, mode and operator attestation"],
                  ["Methodology", "Passive-only checks and explicit limitations"],
                  ["Technology fingerprints", "Inferred stack with confidence and evidence"],
                  ["Attack surface", "Discovered endpoints, forms, parameters and test coverage"],
                  ["Detailed findings", "Evidence, CWE/WASC, OWASP mapping and scanner remediation"],
                  ["AI remediation", "Clearly labelled proposals requiring human review"],
                  ["References and timestamps", "Scan ID, generated time and guidance links"],
                ].map(([title, description]) => (
                  <li key={title} className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                    <p className="text-sm font-semibold text-slate-800 dark:text-slate-100">{title}</p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{description}</p>
                  </li>
                ))}
              </ul>
              <Notice tone="info" title="No fabricated content">
                A clean passive report is not a security certificate. Missing alerts are not proof that a class of
                vulnerability is absent.
              </Notice>
            </Panel>

            <Panel title="Selected scan">
              <dl className="space-y-2 text-sm">
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Target</dt>
                  <dd className="break-all text-right font-medium">{scan.target_label}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Scan ID</dt>
                  <dd className="font-mono text-xs">{scan.id}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Status</dt>
                  <dd>
                    <StatusBadge status={scan.status} />
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Mode</dt>
                  <dd className="font-mono text-xs">{scan.mode}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Finished</dt>
                  <dd className="text-xs">{formatDate(scan.finished_at)}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Authorisation</dt>
                  <dd className="text-xs">{scan.authorization_confirmed ? "operator attested" : "not recorded"}</dd>
                </div>
              </dl>
              <div className="mt-4 space-y-2">
                <Link to={`/scans/${scan.id}`} className="btn-secondary w-full">
                  Scan detail
                </Link>
                <Link to={`/attack-surface?scan=${scan.id}`} className="btn-secondary w-full">
                  Attack surface
                </Link>
                <Link to={`/findings?scan=${scan.id}`} className="btn-secondary w-full">
                  Findings
                </Link>
              </div>
            </Panel>
          </div>

          <ShareReport scan={scan} />

          <Panel
            title="Comparison with the previous run"
            description={
              comparison?.previous_scan_id
                ? `Compared with ${shortId(comparison.previous_scan_id)} using stable finding identity`
                : "No earlier completed scan for this target"
            }
            actions={<span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">historical comparison</span>}
          >
            {comparisonError ? <ErrorBlock message={comparisonError} /> : null}
            {loadingComparison ? (
              <LoadingBlock message="Building comparison…" />
            ) : comparison ? (
              <div className="space-y-5">
                <div className="grid gap-3 sm:grid-cols-4">
                  <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
                    <p className="section-label">New</p>
                    <p className="mt-1 text-xl font-bold text-red-600 dark:text-red-400">{comparison.new_count}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
                    <p className="section-label">Resolved</p>
                    <p className="mt-1 text-xl font-bold text-emerald-600 dark:text-emerald-400">
                      {comparison.resolved_count}
                    </p>
                  </div>
                  <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
                    <p className="section-label">Persistent</p>
                    <p className="mt-1 text-xl font-bold text-slate-700 dark:text-slate-200">
                      {comparison.persistent_count}
                    </p>
                  </div>
                  <div className="rounded-lg bg-slate-50 p-3 dark:bg-ink-850">
                    <p className="section-label">Severity changes</p>
                    <p className="mt-1 text-xl font-bold text-amber-600 dark:text-amber-400">
                      {comparison.severity_changes.length}
                    </p>
                  </div>
                </div>

                {comparison.new.length ? (
                  <div>
                    <p className="section-label">New findings</p>
                    <ul className="mt-1 space-y-2">
                      {comparison.new.slice(0, 12).map((item) => (
                        <li key={item.key} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 p-2 text-sm dark:border-slate-700">
                          <SeverityBadge severity={item.severity} />
                          <span className="font-semibold">{item.title}</span>
                          <span className="break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {item.endpoint}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {comparison.resolved.length ? (
                  <div>
                    <p className="section-label">Resolved findings</p>
                    <ul className="mt-1 space-y-2">
                      {comparison.resolved.slice(0, 12).map((item) => (
                        <li key={item.key} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 p-2 text-sm dark:border-slate-700">
                          <SeverityBadge severity={item.severity} />
                          <span className="font-semibold">{item.title}</span>
                          <span className="break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {item.endpoint}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {!comparison.new.length && !comparison.resolved.length && !comparison.severity_changes.length ? (
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    No differences were detected between these runs. This is not proof that the target is unchanged:
                    only the passive observations are compared.
                  </p>
                ) : null}
              </div>
            ) : (
              <EmptyBlock title="Comparison unavailable">Run the same target twice to compare findings.</EmptyBlock>
            )}
          </Panel>
        </>
      ) : scans.length ? (
        <EmptyBlock title="Select a scan">Choose a completed scan to view its reports.</EmptyBlock>
      ) : null}
    </div>
  );
}
