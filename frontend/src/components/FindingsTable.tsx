import { Link } from "react-router-dom";
import type { FindingSummary } from "../lib/types";
import { shortId } from "../lib/format";
import { AiBadge, EmptyBlock, HumanBadge, SeverityBadge } from "./ui";

export default function FindingsTable({
  items,
  emptyTitle = "No findings",
  emptyMessage = "No findings matched the current filters.",
  showScan = false,
}: {
  items: FindingSummary[];
  emptyTitle?: string;
  emptyMessage?: string;
  showScan?: boolean;
}) {
  if (!items.length) {
    return <EmptyBlock title={emptyTitle}>{emptyMessage}</EmptyBlock>;
  }

  return (
    <div className="overflow-x-auto">
      <table className="min-w-full divide-y divide-slate-200 dark:divide-slate-800">
        <thead className="bg-slate-50 dark:bg-ink-850">
          <tr>
            <th className="th">Severity</th>
            <th className="th">Finding</th>
            <th className="th">Endpoint</th>
            <th className="th hidden md:table-cell">Source</th>
            <th className="th">AI</th>
            <th className="th hidden sm:table-cell">Human review</th>
            {showScan ? <th className="th">Scan</th> : null}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
          {items.map((finding) => (
            <tr key={finding.id} className="align-top transition hover:bg-slate-50 dark:hover:bg-slate-800/40">
              <td className="td">
                <SeverityBadge severity={finding.severity} />
              </td>
              <td className="td max-w-md">
                <Link
                  to={`/findings/${finding.id}`}
                  className="font-semibold text-slate-800 hover:text-sky-700 hover:underline dark:text-slate-100 dark:hover:text-sky-400"
                >
                  {finding.title}
                </Link>
                <p className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {finding.rule_id} · {finding.category}
                  {finding.cwe_id ? ` · CWE-${finding.cwe_id}` : ""}
                </p>
              </td>
              <td className="td max-w-xs">
                <code className="break-all font-mono text-[11px] text-slate-600 dark:text-slate-300">
                  {finding.method ?? "GET"} {finding.endpoint}
                </code>
              </td>
              <td className="td hidden md:table-cell">
                <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                  {finding.source}
                </span>
              </td>
              <td className="td">
                <AiBadge status={finding.ai_status} />
              </td>
              <td className="td hidden sm:table-cell">
                <HumanBadge status={finding.human_status} />
              </td>
              {showScan ? (
                <td className="td">
                  <Link
                    to={`/scans/${finding.scan_id}`}
                    className="font-mono text-xs text-sky-700 hover:underline dark:text-sky-400"
                  >
                    {shortId(finding.scan_id)}
                  </Link>
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
