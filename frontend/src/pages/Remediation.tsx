import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ApiError, api } from "../lib/api";
import type {
  FindingList,
  FindingSummary,
  RemediationAdvice,
  ResolutionGuide,
} from "../lib/types";
import { shortId } from "../lib/format";
import ResolutionRoadmap from "../components/ResolutionRoadmap";
import {
  AiBadge,
  EmptyBlock,
  ErrorBlock,
  Icon,
  LoadingBlock,
  Notice,
  Panel,
  SeverityBadge,
} from "../components/ui";

function ListBlock({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div>
      <p className="section-label">{title}</p>
      <ol className="mt-1 list-decimal space-y-1 pl-5 text-sm text-slate-700 dark:text-slate-300">
        {items.map((item, index) => (
          <li key={`${title}-${index}`}>{item}</li>
        ))}
      </ol>
    </div>
  );
}

function BulletBlock({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div>
      <p className="section-label">{title}</p>
      <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-slate-700 dark:text-slate-300">
        {items.map((item, index) => (
          <li key={`${title}-${index}`}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

export default function Remediation() {
  const [params, setParams] = useSearchParams();
  const selected = params.get("finding") ?? "";
  const [findings, setFindings] = useState<FindingList | null>(null);
  const [advice, setAdvice] = useState<RemediationAdvice | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingAdvice, setLoadingAdvice] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [resolution, setResolution] = useState<ResolutionGuide | null>(null);
  const [resolutionLoading, setResolutionLoading] = useState(false);
  const [resolutionError, setResolutionError] = useState<string | null>(null);

  const [language, setLanguage] = useState("auto");
  const [context, setContext] = useState("");
  const [snippet, setSnippet] = useState("");
  const [generating, setGenerating] = useState(false);
  const [query, setQuery] = useState("");

  const loadFindings = useCallback(async () => {
    try {
      const payload = await api.listFindings({ limit: 200, sort: "severity" });
      setFindings(payload);
      setError(null);
      if (!selected && payload.items.length) {
        setParams({ finding: payload.items[0].id }, { replace: true });
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load findings");
    } finally {
      setLoading(false);
    }
  }, [selected, setParams]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  const loadAdvice = useCallback(async (id: string) => {
    if (!id) return;
    setLoadingAdvice(true);
    setAdvice(null);
    try {
      const payload = await api.getRemediation(id);
      setAdvice(payload);
    } catch (cause) {
      if (!(cause instanceof ApiError && cause.status === 404)) {
        setActionError(cause instanceof Error ? cause.message : "Failed to load remediation advice");
      }
    } finally {
      setLoadingAdvice(false);
    }
  }, []);

  useEffect(() => {
    if (!selected || !findings) return;
    const item = findings.items.find((entry) => entry.id === selected);
    if (!item || !item.has_remediation) {
      setAdvice(null);
      return;
    }
    loadAdvice(selected);
  }, [selected, findings, loadAdvice]);

  useEffect(() => {
    if (!selected) {
      setResolution(null);
      setResolutionError(null);
      return;
    }
    let active = true;
    setResolutionLoading(true);
    setResolutionError(null);
    setResolution(null);
    api
      .resolution(selected)
      .then((payload) => {
        if (active) setResolution(payload);
      })
      .catch((cause: unknown) => {
        if (active) {
          setResolutionError(
            cause instanceof Error ? cause.message : "Failed to load the resolution roadmap",
          );
        }
      })
      .finally(() => {
        if (active) setResolutionLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selected]);

  const filtered = useMemo(() => {
    const items = findings?.items ?? [];
    const needle = query.trim().toLowerCase();
    if (!needle) return items;
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(needle) ||
        item.rule_id.toLowerCase().includes(needle) ||
        item.endpoint.toLowerCase().includes(needle),
    );
  }, [findings, query]);

  const selectedFinding: FindingSummary | undefined = findings?.items.find((item) => item.id === selected);

  const generate = async () => {
    if (!selected) return;
    setGenerating(true);
    setActionError(null);
    try {
      const payload = await api.generateRemediation(selected, {
        language: language.trim() || "auto",
        context: context.trim() || null,
        code_snippet: snippet.trim() || null,
      });
      setAdvice(payload);
      if (payload.status !== "completed") {
        setActionError(payload.error_message ?? `Remediation finished with status '${payload.status}'.`);
      }
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Could not generate remediation advice");
    } finally {
      setGenerating(false);
    }
  };

  if (loading) return <LoadingBlock message="Loading findings…" />;
  if (error) return <ErrorBlock message={error} onRetry={loadFindings} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-emerald-700 dark:text-emerald-400">
            AI remediation assistant
          </p>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Proposed fixes for human review
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            The assistant explains a stored finding and proposes a defensive fix. Nothing is applied automatically.
            Submitted snippets are sent to the model but never stored in the database, reports or logs.
          </p>
        </div>
        <Link to="/findings" className="btn-secondary">
          <Icon name="search" className="h-4 w-4" /> All findings
        </Link>
      </div>

      <Notice tone="warning" title="Advisory only">
        Every proposal must be reviewed, tested and approved by a human. The assistant cannot confirm that a system
        was patched, and it does not send exploit payloads.
      </Notice>

      <div className="grid gap-6 lg:grid-cols-[22rem_1fr]">
        <Panel
          title="Choose a finding"
          description={findings ? `${findings.total} finding(s) stored` : "Loading…"}
          actions={
            <input
              type="search"
              className="input max-w-[10rem]"
              placeholder="Filter"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              aria-label="Filter findings"
            />
          }
        >
          {filtered.length ? (
            <ul className="max-h-[34rem] space-y-2 overflow-y-auto pr-1">
              {filtered.map((finding) => (
                <li key={finding.id}>
                  <button
                    type="button"
                    onClick={() => {
                      setActionError(null);
                      setParams({ finding: finding.id });
                    }}
                    className={`w-full rounded-lg border p-3 text-left transition ${
                      selected === finding.id
                        ? "border-sky-500 bg-sky-50 ring-2 ring-sky-500/20 dark:bg-sky-500/10"
                        : "border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <AiBadge status={finding.ai_status} />
                    </div>
                    <p className="mt-1 text-sm font-semibold text-slate-800 dark:text-slate-100">{finding.title}</p>
                    <p className="mt-0.5 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {finding.rule_id} · {finding.endpoint}
                    </p>
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyBlock title="No findings">Run a scan first, or adjust the filter.</EmptyBlock>
          )}
        </Panel>

        <div className="space-y-6">
          {selectedFinding ? (
            <Panel
              title={selectedFinding.title}
              description={`${selectedFinding.rule_id} · ${selectedFinding.endpoint}`}
              actions={
                <Link to={`/findings/${selectedFinding.id}`} className="btn-secondary">
                  Finding detail
                </Link>
              }
            >
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selectedFinding.severity} />
                <AiBadge status={selectedFinding.ai_status} />
                <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                  {selectedFinding.source}
                </span>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {shortId(selectedFinding.id)}
                </span>
              </div>
            </Panel>
          ) : null}

          {selected ? (
            <Panel
              title="Resolution roadmap & hints"
              description="Deterministic guidance derived from the scanner rule or category"
            >
              {resolutionLoading ? (
                <LoadingBlock message="Building resolution roadmap…" />
              ) : resolutionError ? (
                <ErrorBlock title="Roadmap unavailable" message={resolutionError} />
              ) : resolution ? (
                <ResolutionRoadmap guide={resolution} />
              ) : null}
            </Panel>
          ) : null}

          <Panel title="Optional developer context" description="Sent to the model for this request only">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="remediation-language">
                  Language / framework
                </label>
                <input
                  id="remediation-language"
                  className="input"
                  placeholder="python, node, php, java, auto"
                  value={language}
                  onChange={(event) => setLanguage(event.target.value)}
                />
              </div>
              <div>
                <label className="label" htmlFor="remediation-context">
                  Deployment context (optional)
                </label>
                <input
                  id="remediation-context"
                  className="input"
                  placeholder="e.g. Express API behind nginx"
                  value={context}
                  onChange={(event) => setContext(event.target.value)}
                />
              </div>
            </div>
            <div className="mt-4">
              <label className="label" htmlFor="remediation-snippet">
                Relevant source snippet (optional, never stored)
              </label>
              <textarea
                id="remediation-snippet"
                className="input min-h-[140px] font-mono text-xs"
                maxLength={8000}
                placeholder="Paste only the code needed to understand the issue. Remove secrets first."
                value={snippet}
                onChange={(event) => setSnippet(event.target.value)}
              />
              <p className="mt-1 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Do not paste credentials, tokens or personal data.</span>
                <span>{snippet.length}/8000</span>
              </p>
            </div>
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <button
                type="button"
                className="btn-primary"
                onClick={generate}
                disabled={!selected || generating}
              >
                <Icon name="sparkles" className="h-4 w-4" />
                {generating ? "Generating…" : advice ? "Regenerate proposal" : "Generate proposal"}
              </button>
              {advice ? (
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  {advice.status} · {advice.model ?? "unknown model"} · prompt v{advice.prompt_version}
                </span>
              ) : null}
            </div>
          </Panel>

          {actionError ? <ErrorBlock title="Remediation unavailable" message={actionError} /> : null}

          {loadingAdvice ? (
            <LoadingBlock message="Loading stored proposal…" />
          ) : advice ? (
            <Panel
              title="Proposal"
              description={advice.disclaimer}
              actions={
                advice.status === "completed" ? (
                  <span className="chip bg-emerald-500/10 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300">
                    needs human review
                  </span>
                ) : (
                  <span className="chip bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300">
                    {advice.status}
                  </span>
                )
              }
            >
              {advice.status === "completed" ? (
                <div className="space-y-5">
                  <div>
                    <p className="section-label">Explanation</p>
                    <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                      {advice.explanation}
                    </p>
                  </div>
                  <div>
                    <p className="section-label">Root cause</p>
                    <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                      {advice.root_cause}
                    </p>
                  </div>
                  <div>
                    <p className="section-label">Risk</p>
                    <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">{advice.risk}</p>
                  </div>
                  <ListBlock title="Step-by-step remediation" items={advice.remediation_steps} />
                  <BulletBlock title="Secure coding guidance" items={advice.secure_coding} />
                  {advice.before_code ? (
                    <div>
                      <p className="section-label">Before (illustrative)</p>
                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded-lg bg-slate-900 p-4 font-mono text-xs text-slate-100">
                        {advice.before_code}
                      </pre>
                    </div>
                  ) : null}
                  {advice.after_code ? (
                    <div>
                      <p className="section-label">After (illustrative)</p>
                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded-lg bg-slate-900 p-4 font-mono text-xs text-slate-100">
                        {advice.after_code}
                      </pre>
                    </div>
                  ) : null}
                  <ListBlock title="Testing recommendations" items={advice.testing_steps} />
                  <ListBlock title="Verification steps" items={advice.verification_steps} />
                  <BulletBlock title="Limitations" items={advice.limitations} />
                  {advice.references.length ? (
                    <div>
                      <p className="section-label">References</p>
                      <ul className="mt-1 space-y-1 text-sm">
                        {advice.references.map((reference) => (
                          <li key={reference.url}>
                            <a
                              href={reference.url}
                              target="_blank"
                              rel="noreferrer"
                              className="text-sky-700 underline dark:text-sky-400"
                            >
                              {reference.title}
                            </a>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </div>
              ) : (
                <div className="space-y-3">
                  <p className="text-sm text-slate-700 dark:text-slate-300">
                    {advice.error_message ?? "No usable structured advice was produced."}
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    The scanner finding is unaffected. Check the AI provider configuration, then try again.
                  </p>
                </div>
              )}
            </Panel>
          ) : (
            <EmptyBlock title="No proposal stored for this finding">
              Add optional context and generate a proposal. The model receives the stored evidence and any snippet you
              provide.
            </EmptyBlock>
          )}
        </div>
      </div>
    </div>
  );
}
