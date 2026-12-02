import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import clsx from "clsx";
import { api } from "../lib/api";
import type {
  Analysis,
  FindingDetail as FindingDetailData,
  HumanStatus,
  RemediationAdvice,
  ResolutionGuide,
  Severity,
} from "../lib/types";
import { formatDate, HUMAN_LABEL, shortId } from "../lib/format";
import ResolutionRoadmap from "../components/ResolutionRoadmap";
import {
  AiBadge,
  EmptyBlock,
  ErrorBlock,
  HumanBadge,
  Icon,
  KeyValue,
  LoadingBlock,
  Notice,
  Panel,
  SeverityBadge,
  StatusBadge,
} from "../components/ui";

const AI_TERMINAL = new Set(["completed", "failed", "unavailable", "disabled", "skipped"]);

function ListBlock({ title, items }: { title: string; items: string[] }) {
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

export default function FindingDetail() {
  const { findingId = "" } = useParams();
  const [finding, setFinding] = useState<FindingDetailData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  const [remediation, setRemediation] = useState<RemediationAdvice | null>(null);
  const [remLanguage, setRemLanguage] = useState("auto");
  const [remContext, setRemContext] = useState("");
  const [remSnippet, setRemSnippet] = useState("");
  const [remGenerating, setRemGenerating] = useState(false);
  const [remError, setRemError] = useState<string | null>(null);

  const [resolution, setResolution] = useState<ResolutionGuide | null>(null);
  const [resolutionLoading, setResolutionLoading] = useState(true);
  const [resolutionError, setResolutionError] = useState<string | null>(null);

  const [humanStatus, setHumanStatus] = useState<HumanStatus>("unreviewed");
  const [notes, setNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [reviewMessage, setReviewMessage] = useState<string | null>(null);
  const [reviewError, setReviewError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const payload = await api.getFinding(findingId);
      setFinding(payload);
      setRemediation(payload.remediation_advice ?? null);
      setHumanStatus(payload.human_status);
      setNotes(payload.human_notes ?? "");
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load the finding");
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    let active = true;
    setResolutionLoading(true);
    setResolutionError(null);
    api
      .resolution(findingId)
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
  }, [findingId]);

  const requestAnalysis = async () => {
    setAnalyzing(true);
    setAnalysisError(null);
    try {
      const analysis: Analysis = await api.analyzeFinding(findingId);
      setFinding((current) => (current ? { ...current, analysis, ai_status: analysis.status } : current));
      if (analysis.status !== "completed") {
        setAnalysisError(analysis.error_message ?? `AI analysis finished with status '${analysis.status}'.`);
      }
    } catch (cause) {
      setAnalysisError(cause instanceof Error ? cause.message : "AI analysis request failed");
    } finally {
      setAnalyzing(false);
    }
  };

  const requestRemediation = async () => {
    setRemGenerating(true);
    setRemError(null);
    try {
      const payload = await api.generateRemediation(findingId, {
        language: remLanguage.trim() || "auto",
        context: remContext.trim() || null,
        code_snippet: remSnippet.trim() || null,
      });
      setRemediation(payload);
      if (payload.status !== "completed") {
        setRemError(payload.error_message ?? `Remediation finished with status '${payload.status}'.`);
      }
    } catch (cause) {
      setRemError(cause instanceof Error ? cause.message : "AI remediation request failed");
    } finally {
      setRemGenerating(false);
    }
  };

  const saveReview = async () => {
    setSaving(true);
    setReviewError(null);
    setReviewMessage(null);
    try {
      const updated = await api.reviewFinding(findingId, {
        human_status: humanStatus,
        human_notes: notes.trim() ? notes.trim() : null,
      });
      setFinding(updated);
      setReviewMessage(`Human review saved as "${HUMAN_LABEL[humanStatus]}".`);
    } catch (cause) {
      setReviewError(cause instanceof Error ? cause.message : "Could not save the review");
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <LoadingBlock message="Loading finding…" />;
  if (error) return <ErrorBlock message={error} onRetry={load} />;
  if (!finding) return <ErrorBlock message="Finding not found" />;

  const analysis = finding.analysis;
  const aiCompleted = analysis?.status === "completed";
  const canRequestAi = !analyzing && (!analysis || !AI_TERMINAL.has(analysis.status));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity as Severity} />
            <AiBadge status={finding.ai_status} />
            <HumanBadge status={finding.human_status} />
            <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
              {finding.source}
            </span>
          </div>
          <h2 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            {finding.title}
          </h2>
          <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
            {finding.rule_id} · {finding.method ?? "GET"} {finding.endpoint}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {finding.scan ? (
            <>
              <Link to={`/scans/${finding.scan.id}`} className="btn-secondary">
                Scan {shortId(finding.scan.id)}
              </Link>
              <a
                href={api.reportUrl(finding.scan.id, "html")}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary"
              >
                <Icon name="external" className="h-4 w-4" /> Report
              </a>
            </>
          ) : null}
          <Link to="/findings" className="btn-secondary">
            All findings
          </Link>
        </div>
      </div>

      <Notice tone="warning" title="Read the three layers separately">
        <span className="font-semibold">Scanner detected</span> is factual output from ZAP or the Python checks.{" "}
        <span className="font-semibold">AI assessed</span> is an interpretation by a local language model and may be
        wrong. <span className="font-semibold">Human verified</span> is only what a reviewer records below. An AI
        opinion never confirms a finding.
      </Notice>

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <Panel title="1. Original scanner output" description="Unmodified apart from secret redaction and length caps">
            <dl>
              <KeyValue label="Rule ID">
                <span className="font-mono">{finding.rule_id}</span>
              </KeyValue>
              <KeyValue label="Scanner source">{finding.source === "zap" ? "OWASP ZAP" : "Python checks"}</KeyValue>
              <KeyValue label="Scanner severity">
                <SeverityBadge severity={finding.severity as Severity} />
              </KeyValue>
              <KeyValue label="Scanner confidence">{finding.confidence ?? "not stated"}</KeyValue>
              <KeyValue label="Category">{finding.category}</KeyValue>
              <KeyValue label="Endpoint">
                <span className="font-mono text-xs">
                  {finding.method ?? "GET"} {finding.endpoint}
                </span>
              </KeyValue>
              {finding.parameter ? <KeyValue label="Parameter">{finding.parameter}</KeyValue> : null}
              {finding.attack ? <KeyValue label="Attack / payload">{finding.attack}</KeyValue> : null}
              {finding.zap_plugin_id ? <KeyValue label="ZAP plugin">{finding.zap_plugin_id}</KeyValue> : null}
              {finding.cwe_id ? <KeyValue label="CWE">CWE-{finding.cwe_id}</KeyValue> : null}
              {finding.wasc_id ? <KeyValue label="WASC">{finding.wasc_id}</KeyValue> : null}
              <KeyValue label="Detected">{formatDate(finding.created_at)}</KeyValue>
            </dl>
            <p className="mt-4 whitespace-pre-wrap text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              {finding.description || "The scanner supplied no further description."}
            </p>
            {finding.reference_url ? (
              <p className="mt-3 text-xs">
                Scanner reference:{" "}
                <a
                  href={finding.reference_url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-sky-700 underline dark:text-sky-400"
                >
                  {finding.reference_url}
                </a>
              </p>
            ) : null}
          </Panel>

          <Panel title="2. Observable evidence" description="What the scanner actually recorded">
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              Evidence is untrusted data captured from the target. Secrets and cookie values are redacted before
              storage.
            </p>
            <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-lg bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100">
              {finding.evidence || "(no evidence captured)"}
            </pre>
          </Panel>

          <Panel
            title="3. AI-generated interpretation"
            description="Advisory only — generated by a local model from the recorded evidence"
            actions={
              <button type="button" className="btn-primary" onClick={requestAnalysis} disabled={!canRequestAi}>
                <Icon name="sparkles" className="h-4 w-4" />
                {analyzing ? "Analysing…" : analysis ? "Re-run AI analysis" : "Run AI analysis"}
              </button>
            }
          >
            {analysisError ? (
              <div className="mb-4">
                <ErrorBlock title="AI analysis not completed" message={analysisError} />
              </div>
            ) : null}

            {!analysis ? (
              <EmptyBlock title="No AI analysis yet">
                AI analysis is optional. The scanner finding above remains complete and valid without it.
              </EmptyBlock>
            ) : aiCompleted ? (
              <div className="space-y-5">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span className="chip bg-violet-500/10 text-violet-700 ring-violet-500/30 dark:text-violet-300">
                    AI assessed · not human verified
                  </span>
                  <span className="font-mono">{analysis.model ?? "unknown model"}</span>
                  <span>· prompt v{analysis.prompt_version}</span>
                  {analysis.duration_ms ? <span>· {Math.round(analysis.duration_ms)} ms</span> : null}
                </div>

                <div>
                  <p className="section-label">Summary</p>
                  <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                    {analysis.summary}
                  </p>
                </div>

                <ListBlock title="Observed facts (from the evidence)" items={analysis.observed_facts} />

                <div>
                  <p className="section-label">Assessment and what is not proven</p>
                  <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                    {analysis.assessment}
                  </p>
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                    <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                      Evidence support
                    </p>
                    <p className="mt-1 text-sm font-semibold text-slate-800 dark:text-slate-100">
                      {analysis.evidence_support ?? "not stated"}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                    <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                      AI severity recommendation
                    </p>
                    <div className="mt-1 flex items-center gap-2">
                      {analysis.severity_recommendation ? (
                        <SeverityBadge severity={analysis.severity_recommendation} />
                      ) : (
                        <span className="text-sm">not stated</span>
                      )}
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        distinct from scanner severity
                      </span>
                    </div>
                  </div>
                </div>

                <ListBlock title="Suggested remediation steps" items={analysis.remediation_steps} />
                <ListBlock title="Safe verification steps for a reviewer" items={analysis.verification_steps} />
                <ListBlock title="Uncertainty and limitations" items={analysis.limitations} />

                {analysis.references.length ? (
                  <div>
                    <p className="section-label">References (allow-listed domains)</p>
                    <ul className="mt-1 space-y-1 text-sm">
                      {analysis.references.map((reference) => (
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

                {analysis.retrieved_context.length ? (
                  <details className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                    <summary className="cursor-pointer text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                      Retrieved guidance used for this analysis ({analysis.retrieved_context.length})
                    </summary>
                    <ul className="mt-2 space-y-2 text-xs text-slate-600 dark:text-slate-300">
                      {analysis.retrieved_context.map((doc) => (
                        <li key={doc.id}>
                          <a
                            href={doc.url}
                            target="_blank"
                            rel="noreferrer"
                            className="font-semibold text-sky-700 underline dark:text-sky-400"
                          >
                            {doc.title}
                          </a>{" "}
                          — {doc.source} (score {doc.score})
                        </li>
                      ))}
                    </ul>
                  </details>
                ) : null}
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <AiBadge status={analysis.status} />
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                    {analysis.model ?? "unknown model"}
                  </span>
                </div>
                <Notice tone="warning" title="AI analysis did not complete">
                  {analysis.error_message ??
                    "The model returned no usable structured output. Scanner findings are unaffected."}
                </Notice>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Check that Ollama is running (<code className="font-mono">ollama list</code>) and that{" "}
                  <code className="font-mono">OLLAMA_MODEL</code> names an installed model.
                </p>
              </div>
            )}
          </Panel>

          <Panel title="4. Potential security impact" description="Scanner description of why the observation matters">
            <p className="whitespace-pre-wrap text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              {finding.description || "No impact statement was supplied by the scanner."}
            </p>
            <Notice tone="info" title="Scope of this statement">
              Impact depends on deployment context, data sensitivity and reachable functionality. This is a passive
              observation, not a demonstrated exploit.
            </Notice>
          </Panel>

          <Panel title="5. Recommended remediation" description="Guidance from the scanner's rule">
            <p className="whitespace-pre-wrap text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              {finding.remediation || "No remediation text was supplied by the scanner."}
            </p>
          </Panel>

          <Panel
            title="6. Resolution roadmap & hints"
            description="Deterministic, rule/category-based guidance — works without AI"
          >
            {resolutionLoading ? (
              <LoadingBlock message="Building resolution roadmap…" />
            ) : resolutionError ? (
              <ErrorBlock
                title="Roadmap unavailable"
                message={resolutionError}
                onRetry={() => {
                  setResolutionLoading(true);
                  setResolutionError(null);
                  api
                    .resolution(findingId)
                    .then(setResolution)
                    .catch((cause: unknown) =>
                      setResolutionError(
                        cause instanceof Error ? cause.message : "Failed to load the resolution roadmap",
                      ),
                    )
                    .finally(() => setResolutionLoading(false));
                }}
              />
            ) : resolution ? (
              <ResolutionRoadmap guide={resolution} />
            ) : null}
          </Panel>

          <Panel
            title="7. AI remediation proposal"
            description="Advisory only — nothing is changed automatically"
            actions={
              <Link to={`/remediation?finding=${finding.id}`} className="btn-secondary">
                Open full assistant
              </Link>
            }
          >
            <p className="mb-4 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Optional developer context is sent to the model for this request only and is never stored. Do not paste
              credentials, tokens or personal data.
            </p>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="finding-rem-language">
                  Language / framework
                </label>
                <input
                  id="finding-rem-language"
                  className="input"
                  placeholder="auto, python, node, php, java…"
                  value={remLanguage}
                  onChange={(event) => setRemLanguage(event.target.value)}
                />
              </div>
              <div>
                <label className="label" htmlFor="finding-rem-context">
                  Deployment context (optional)
                </label>
                <input
                  id="finding-rem-context"
                  className="input"
                  placeholder="e.g. Flask app behind nginx"
                  value={remContext}
                  onChange={(event) => setRemContext(event.target.value)}
                />
              </div>
            </div>
            <div className="mt-3">
              <label className="label" htmlFor="finding-rem-snippet">
                Relevant source snippet (optional, never stored)
              </label>
              <textarea
                id="finding-rem-snippet"
                className="input min-h-[110px] font-mono text-xs"
                maxLength={8000}
                placeholder="Paste only the code needed to understand the issue. Remove secrets first."
                value={remSnippet}
                onChange={(event) => setRemSnippet(event.target.value)}
              />
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-3">
              <button
                type="button"
                className="btn-primary"
                onClick={requestRemediation}
                disabled={remGenerating}
              >
                <Icon name="wrench" className="h-4 w-4" />
                {remGenerating ? "Generating…" : remediation ? "Regenerate proposal" : "Generate proposal"}
              </button>
              {remediation ? (
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  {remediation.status} · {remediation.model ?? "unknown model"}
                </span>
              ) : null}
            </div>

            {remError ? (
              <div className="mt-4">
                <ErrorBlock title="Remediation not completed" message={remError} />
              </div>
            ) : null}

            {remediation?.status === "completed" ? (
              <div className="mt-5 space-y-4">
                <Notice tone="warning" title="Human review required">
                  {remediation.disclaimer}
                </Notice>
                <div>
                  <p className="section-label">Explanation</p>
                  <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                    {remediation.explanation}
                  </p>
                </div>
                <div>
                  <p className="section-label">Root cause</p>
                  <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                    {remediation.root_cause}
                  </p>
                </div>
                <div>
                  <p className="section-label">Risk</p>
                  <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                    {remediation.risk}
                  </p>
                </div>
                <ListBlock title="Step-by-step remediation" items={remediation.remediation_steps} />
                <ListBlock title="Secure coding guidance" items={remediation.secure_coding} />
                {remediation.before_code ? (
                  <div>
                    <p className="section-label">Before (illustrative)</p>
                    <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded-lg bg-slate-900 p-4 font-mono text-xs text-slate-100">
                      {remediation.before_code}
                    </pre>
                  </div>
                ) : null}
                {remediation.after_code ? (
                  <div>
                    <p className="section-label">After (illustrative)</p>
                    <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded-lg bg-slate-900 p-4 font-mono text-xs text-slate-100">
                      {remediation.after_code}
                    </pre>
                  </div>
                ) : null}
                <ListBlock title="Testing recommendations" items={remediation.testing_steps} />
                <ListBlock title="Verification steps" items={remediation.verification_steps} />
                <ListBlock title="Limitations" items={remediation.limitations} />
              </div>
            ) : remediation ? (
              <div className="mt-4">
                <Notice tone="warning" title={`Remediation status: ${remediation.status}`}>
                  {remediation.error_message ?? "No usable proposal was produced. The scanner finding remains valid."}
                </Notice>
              </div>
            ) : (
              <div className="mt-4">
                <EmptyBlock title="No proposal yet">
                  Generate a proposal above. The model receives the stored evidence and any snippet you provide.
                </EmptyBlock>
              </div>
            )}
          </Panel>

          <Panel title="8. References" description="OWASP, CWE and scanner documentation">
            <ul className="space-y-2 text-sm">
              {finding.cwe_id ? (
                <li>
                  <a
                    href={`https://cwe.mitre.org/data/definitions/${finding.cwe_id.replace(/[^0-9]/g, "")}.html`}
                    target="_blank"
                    rel="noreferrer"
                    className="text-sky-700 underline dark:text-sky-400"
                  >
                    MITRE CWE-{finding.cwe_id.replace(/[^0-9]/g, "")}
                  </a>
                </li>
              ) : null}
              {finding.reference_url ? (
                <li>
                  <a
                    href={finding.reference_url}
                    target="_blank"
                    rel="noreferrer"
                    className="break-all text-sky-700 underline dark:text-sky-400"
                  >
                    {finding.reference_url}
                  </a>
                </li>
              ) : null}
              <li>
                <a
                  href="https://owasp.org/www-project-web-security-testing-guide/"
                  target="_blank"
                  rel="noreferrer"
                  className="text-sky-700 underline dark:text-sky-400"
                >
                  OWASP Web Security Testing Guide
                </a>
              </li>
              <li>
                <a
                  href="https://cheatsheetseries.owasp.org/"
                  target="_blank"
                  rel="noreferrer"
                  className="text-sky-700 underline dark:text-sky-400"
                >
                  OWASP Cheat Sheet Series
                </a>
              </li>
              {finding.source === "zap" ? (
                <li>
                  <a
                    href="https://www.zaproxy.org/docs/alerts/"
                    target="_blank"
                    rel="noreferrer"
                    className="text-sky-700 underline dark:text-sky-400"
                  >
                    OWASP ZAP alert documentation
                  </a>
                </li>
              ) : null}
            </ul>
          </Panel>

          <Panel title="9. Uncertainty and limitations">
            <ul className="list-disc space-y-2 pl-5 text-sm text-slate-700 dark:text-slate-300">
              <li>
                Passive testing observes traffic and response configuration only. It does not attempt exploitation,
                so exploitability is not established.
              </li>
              <li>
                A scanner severity is an initial triage label, not a calibrated probability or a business risk
                rating.
              </li>
              <li>
                Missing, repeated or partial alerts do not prove the absence of a vulnerability, and one alert does
                not prove its presence.
              </li>
              <li>
                Pages behind authentication, unlinked routes or functionality the crawler did not reach were not
                assessed.
              </li>
              <li>
                AI text is generated by a small local model. It may be incomplete or wrong, and it never changes the
                scanner severity.
              </li>
            </ul>
          </Panel>
        </div>

        <div className="space-y-6">
          <Panel title="10. Human verification" description="Recorded separately from scanner and AI output">
            <div className="space-y-4">
              <div>
                <label className="label" htmlFor="human-status">
                  Review decision
                </label>
                <select
                  id="human-status"
                  className="input"
                  value={humanStatus}
                  onChange={(event) => setHumanStatus(event.target.value as HumanStatus)}
                >
                  <option value="unreviewed">Unreviewed</option>
                  <option value="confirmed">Confirmed by human</option>
                  <option value="false_positive">False positive</option>
                  <option value="accepted_risk">Accepted risk</option>
                </select>
              </div>
              <div>
                <label className="label" htmlFor="human-notes">
                  Reviewer notes
                </label>
                <textarea
                  id="human-notes"
                  className="input min-h-[110px]"
                  maxLength={2000}
                  placeholder="What did you check? What did you observe? Why this decision?"
                  value={notes}
                  onChange={(event) => setNotes(event.target.value)}
                />
                <p className="mt-1 text-right text-[11px] text-slate-500 dark:text-slate-400">
                  {notes.length}/2000
                </p>
              </div>
              {reviewError ? <ErrorBlock title="Review not saved" message={reviewError} /> : null}
              {reviewMessage ? <Notice tone="info">{reviewMessage}</Notice> : null}
              <button type="button" className="btn-primary w-full" onClick={saveReview} disabled={saving}>
                {saving ? "Saving…" : "Save human review"}
              </button>
              <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                Only a human decision changes the review status. The AI cannot mark a finding confirmed.
              </p>
              {finding.reviewed_at ? (
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Last reviewed {formatDate(finding.reviewed_at)}
                </p>
              ) : null}
            </div>
          </Panel>

          <Panel title="Three-layer status">
            <ul className="space-y-3 text-sm">
              <li className="flex items-center justify-between gap-2">
                <span className="text-slate-600 dark:text-slate-300">Scanner detected</span>
                <span className={clsx("chip", "bg-slate-500/10 text-slate-700 ring-slate-500/30 dark:text-slate-200")}>
                  {finding.severity}
                </span>
              </li>
              <li className="flex items-center justify-between gap-2">
                <span className="text-slate-600 dark:text-slate-300">AI assessed</span>
                {aiCompleted && analysis?.severity_recommendation ? (
                  <SeverityBadge severity={analysis.severity_recommendation} />
                ) : (
                  <AiBadge status={finding.ai_status} />
                )}
              </li>
              <li className="flex items-center justify-between gap-2">
                <span className="text-slate-600 dark:text-slate-300">Human verified</span>
                <HumanBadge status={finding.human_status} />
              </li>
            </ul>
          </Panel>

          {finding.scan ? (
            <Panel title="Parent scan">
              <dl>
                <KeyValue label="Scan id">
                  <span className="font-mono text-xs">{finding.scan.id}</span>
                </KeyValue>
                <KeyValue label="Target">{finding.scan.target_label}</KeyValue>
                <KeyValue label="Mode">{finding.scan.mode}</KeyValue>
                <KeyValue label="Status">
                  <StatusBadge status={finding.scan.status} />
                </KeyValue>
                <KeyValue label="Created">{formatDate(finding.scan.created_at)}</KeyValue>
              </dl>
              <Link to={`/scans/${finding.scan.id}`} className="btn-secondary mt-3 w-full">
                Open scan detail
              </Link>
            </Panel>
          ) : null}
        </div>
      </div>
    </div>
  );
}
