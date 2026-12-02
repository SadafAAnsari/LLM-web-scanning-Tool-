import { useState } from "react";
import type { ResolutionGuide, ResolutionOrigin } from "../lib/types";
import { Icon, Notice } from "./ui";

const ORIGIN_LABEL: Record<ResolutionOrigin, string> = {
  rule: "Rule-specific roadmap",
  category: "Category roadmap",
  generic: "General roadmap",
};

function BulletList({ items, ordered = false }: { items: string[]; ordered?: boolean }) {
  if (!items.length) return null;
  const List = ordered ? "ol" : "ul";
  return (
    <List
      className={`mt-1 space-y-1 pl-5 text-sm text-slate-700 dark:text-slate-300 ${
        ordered ? "list-decimal" : "list-disc"
      }`}
    >
      {items.map((item, index) => (
        <li key={`${item}-${index}`}>{item}</li>
      ))}
    </List>
  );
}

/**
 * Deterministic hints/roadmap for one finding. It is independent of the AI
 * provider, so it remains available when the model is offline.
 */
export default function ResolutionRoadmap({ guide }: { guide: ResolutionGuide }) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);

  const copyChecklist = async () => {
    const lines = [
      `SENTINELAI resolution checklist — ${guide.rule_id}`,
      guide.title,
      "",
      "Quick hints:",
      ...guide.quick_hints.map((hint) => `- ${hint}`),
      "",
      "Acceptance criteria:",
      ...guide.acceptance_criteria.map((item) => `[ ] ${item}`),
      "",
      "Verification:",
      ...guide.verification_steps.map((item) => `[ ] ${item}`),
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setCopied(true);
      setCopyError(false);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      setCopyError(true);
    }
  };

  return (
    <div className="space-y-5">
      <Notice tone="info" title="Deterministic guidance — no AI required">
        {guide.notice}
      </Notice>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="chip bg-emerald-500/10 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300">
          {ORIGIN_LABEL[guide.generated_from]}
        </span>
        <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
          Effort: {guide.effort}
        </span>
        <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
          Owner: {guide.owner}
        </span>
        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
          {guide.rule_id} · {guide.category}
        </span>
        <button type="button" className="btn-secondary ml-auto px-2.5 py-1 text-xs" onClick={copyChecklist}>
          <Icon name={copied ? "check" : "report"} className="h-3.5 w-3.5" />
          {copied ? "Copied" : "Copy checklist"}
        </button>
      </div>
      {copyError ? (
        <p className="text-xs text-rose-700 dark:text-rose-300">
          Clipboard access was refused. Select the checklist below and copy it manually.
        </p>
      ) : null}

      <div>
        <p className="section-label">What this issue means</p>
        <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">{guide.summary}</p>
      </div>

      <div>
        <p className="section-label">Why it matters</p>
        <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">{guide.why_it_matters}</p>
      </div>

      <div className="rounded-lg border border-sky-200/70 bg-sky-50/70 p-4 dark:border-sky-900/60 dark:bg-sky-950/20">
        <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-sky-800 dark:text-sky-300">
          Three quick hints
        </p>
        <ol className="mt-2 space-y-2 text-sm text-sky-950 dark:text-sky-100">
          {guide.quick_hints.map((hint, index) => (
            <li key={`${hint}-${index}`} className="flex gap-2">
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-sky-600 text-[11px] font-bold text-white">
                {index + 1}
              </span>
              <span className="leading-relaxed">{hint}</span>
            </li>
          ))}
        </ol>
      </div>

      <div>
        <p className="section-label">Roadmap</p>
        <ol className="mt-2 space-y-3">
          {guide.phases.map((phase) => (
            <li
              key={phase.phase}
              className="rounded-lg border border-slate-200 p-4 dark:border-slate-700"
            >
              <p className="text-xs font-semibold uppercase tracking-wide text-sky-700 dark:text-sky-400">
                {phase.phase}
              </p>
              <p className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-white">{phase.title}</p>
              <BulletList items={phase.actions} />
            </li>
          ))}
        </ol>
      </div>

      <div className="grid gap-5 sm:grid-cols-2">
        <div>
          <p className="section-label">Acceptance criteria</p>
          <ul className="mt-1 space-y-1 text-sm text-slate-700 dark:text-slate-300">
            {guide.acceptance_criteria.map((item, index) => (
              <li key={`${item}-${index}`} className="flex gap-2">
                <span
                  aria-hidden="true"
                  className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border border-slate-400 text-[10px] dark:border-slate-500"
                >
                  ✓
                </span>
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <p className="section-label">Verification</p>
          <BulletList items={guide.verification_steps} ordered />
        </div>
      </div>

      <div>
        <p className="section-label">Common pitfalls</p>
        <BulletList items={guide.pitfalls} />
      </div>

      {guide.references.length ? (
        <div>
          <p className="section-label">Authoritative references</p>
          <ul className="mt-1 space-y-1 text-sm">
            {guide.references.map((reference) => (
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
  );
}
