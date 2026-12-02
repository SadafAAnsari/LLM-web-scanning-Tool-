import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { SeverityCounts } from "../lib/types";
import { SEVERITY_COLOURS, SEVERITY_ORDER } from "../lib/format";

export function SeverityDonut({ counts }: { counts: SeverityCounts }) {
  const data = [
    { name: "Critical", value: counts.critical },
    { name: "High", value: counts.high },
    { name: "Medium", value: counts.medium },
    { name: "Low", value: counts.low },
    { name: "Informational", value: counts.informational },
  ];
  const present = data.filter((entry) => entry.value > 0);

  if (!present.length) {
    return (
      <div className="grid h-56 place-items-center rounded-lg border border-dashed border-slate-300 text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
        No findings recorded yet
      </div>
    );
  }

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={present}
            dataKey="value"
            nameKey="name"
            innerRadius={58}
            outerRadius={88}
            paddingAngle={2}
            stroke="none"
          >
            {present.map((entry) => (
              <Cell key={entry.name} fill={SEVERITY_COLOURS[entry.name as keyof typeof SEVERITY_COLOURS]} />
            ))}
          </Pie>
          <Tooltip
            formatter={(value: number, name: string) => [`${value} finding(s)`, name]}
            contentStyle={{ borderRadius: 8, fontSize: 12 }}
          />
        </PieChart>
      </ResponsiveContainer>
      <div className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1">
        {SEVERITY_ORDER.map((severity) => {
          const key = severity.toLowerCase() as keyof SeverityCounts;
          return (
            <span key={severity} className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
              <span
                className="h-2 w-2 rounded-full"
                style={{ background: SEVERITY_COLOURS[severity] }}
                aria-hidden="true"
              />
              {severity} ({counts[key] ?? 0})
            </span>
          );
        })}
      </div>
    </div>
  );
}

const BAR_KEYS = ["Critical", "High", "Medium", "Low", "Informational"] as const;

export function PostureTrendChart({
  data,
}: {
  data: Array<{ short_id: string; score: number; findings: number; created_at: string; target: string }>;
}) {
  if (!data.length) {
    return (
      <div className="grid h-56 place-items-center rounded-lg border border-dashed border-slate-300 text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
        Complete scans to see a posture trend
      </div>
    );
  }

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#64748b" strokeOpacity={0.2} vertical={false} />
          <XAxis dataKey="short_id" tick={{ fontSize: 11 }} stroke="#64748b" />
          <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} stroke="#64748b" />
          <Tooltip
            formatter={(value: number, name: string) => [value, name === "score" ? "Posture score" : name]}
            labelFormatter={(label: string) => `Scan ${label}`}
            contentStyle={{ borderRadius: 8, fontSize: 12 }}
          />
          <Line
            type="monotone"
            dataKey="score"
            stroke="#0284c7"
            strokeWidth={2}
            dot={{ r: 3 }}
            activeDot={{ r: 5 }}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityByScanChart({
  data,
}: {
  data: Array<{
    short_id: string;
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
    Informational: number;
  }>;
}) {
  if (!data.length) {
    return (
      <div className="grid h-56 place-items-center rounded-lg border border-dashed border-slate-300 text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
        Run a scan to see the distribution
      </div>
    );
  }

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#64748b" strokeOpacity={0.2} vertical={false} />
          <XAxis dataKey="short_id" tick={{ fontSize: 11 }} stroke="#64748b" />
          <YAxis allowDecimals={false} tick={{ fontSize: 11 }} stroke="#64748b" />
          <Tooltip contentStyle={{ borderRadius: 8, fontSize: 12 }} />
          <Legend wrapperStyle={{ fontSize: 11 }} />
          {BAR_KEYS.map((key) => (
            <Bar key={key} dataKey={key} stackId="severity" fill={SEVERITY_COLOURS[key]} radius={[3, 3, 0, 0]} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
