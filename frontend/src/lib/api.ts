import type {
  Analysis,
  AppConfig,
  AttackSurface,
  AuditList,
  CreateMonitorInput,
  CreateScanInput,
  Dashboard,
  EffectiveSettings,
  FindingDetail,
  FindingFilters,
  FindingList,
  Health,
  HumanStatus,
  MonitorFrequency,
  MonitorList,
  MonitorSchedule,
  RemediationAdvice,
  RemediationInput,
  ResolutionGuide,
  Scan,
  ScanComparison,
  ScanList,
} from "./types";

const BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function formatDetail(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object" && "msg" in item) {
          const record = item as { msg?: string; loc?: unknown[] };
          const location = Array.isArray(record.loc) ? record.loc.join(".") : "";
          return location ? `${location}: ${record.msg}` : String(record.msg);
        }
        return JSON.stringify(item);
      })
      .join("; ");
  }
  if (detail && typeof detail === "object") return JSON.stringify(detail);
  return "Request failed";
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${BASE}${path}`, {
      ...init,
      headers: {
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        Accept: "application/json",
        ...(init?.headers ?? {}),
      },
    });
  } catch (error) {
    throw new ApiError(
      "Cannot reach the backend API. Is the FastAPI server running on port 8000?",
      0,
    );
  }

  if (!response.ok) {
    let message = `Request failed (HTTP ${response.status})`;
    try {
      const payload = await response.json();
      if (payload && typeof payload === "object" && "detail" in payload) {
        message = formatDetail(payload.detail);
      }
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(message, response.status);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

function toQuery(params: Record<string, unknown>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) {
      value.forEach((item) => {
        if (item !== undefined && item !== null && item !== "") search.append(key, String(item));
      });
    } else {
      search.set(key, String(value));
    }
  }
  const query = search.toString();
  return query ? `?${query}` : "";
}

export const api = {
  health: () => request<Health>("/api/health"),
  config: () => request<AppConfig>("/api/config"),
  dashboard: () => request<Dashboard>("/api/dashboard"),

  listScans: (params: { limit?: number; offset?: number; status?: string } = {}) =>
    request<ScanList>(`/api/scans${toQuery(params)}`),
  getScan: (id: string) => request<Scan>(`/api/scans/${id}`),
  createScan: (body: CreateScanInput) =>
    request<Scan>("/api/scans", { method: "POST", body: JSON.stringify(body) }),
  cancelScan: (id: string) => request<Scan>(`/api/scans/${id}/cancel`, { method: "POST" }),
  scanResources: (id: string) => request<AttackSurface>(`/api/scans/${id}/resources`),
  scanComparison: (id: string, previousScanId?: string) =>
    request<ScanComparison>(
      `/api/scans/${id}/compare${toQuery({ previous_scan_id: previousScanId ?? undefined })}`,
    ),

  scanFindings: (
    id: string,
    params: {
      severity?: string[];
      category?: string;
      endpoint?: string;
      verification?: string;
      source?: string;
      ai_status?: string;
      q?: string;
      sort?: string;
      limit?: number;
      offset?: number;
    } = {},
  ) => request<FindingList>(`/api/scans/${id}/findings${toQuery(params)}`),

  listFindings: (params: Record<string, unknown> = {}) =>
    request<FindingList>(`/api/findings${toQuery(params)}`),
  filters: () => request<FindingFilters>("/api/findings/filters"),
  getFinding: (id: string) => request<FindingDetail>(`/api/findings/${id}`),
  analyzeFinding: (id: string) =>
    request<Analysis>(`/api/findings/${id}/analysis`, { method: "POST" }),
  analyzeScan: (id: string) =>
    request<{ queued: number; message: string }>(`/api/scans/${id}/analyze`, {
      method: "POST",
      body: JSON.stringify({ only_pending: true, limit: 10 }),
    }),
  reviewFinding: (id: string, body: { human_status: HumanStatus; human_notes?: string | null }) =>
    request<FindingDetail>(`/api/findings/${id}/review`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  getRemediation: (id: string) => request<RemediationAdvice>(`/api/findings/${id}/remediation`),
  generateRemediation: (id: string, body: RemediationInput = {}) =>
    request<RemediationAdvice>(`/api/findings/${id}/remediation`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  resolution: (id: string) => request<ResolutionGuide>(`/api/findings/${id}/resolution`),

  listMonitoring: () => request<MonitorList>("/api/monitoring"),
  createMonitor: (body: CreateMonitorInput) =>
    request<MonitorSchedule>("/api/monitoring", { method: "POST", body: JSON.stringify(body) }),
  updateMonitor: (id: string, body: { label?: string; frequency?: MonitorFrequency }) =>
    request<MonitorSchedule>(`/api/monitoring/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  pauseMonitor: (id: string) =>
    request<MonitorSchedule>(`/api/monitoring/${id}/pause`, { method: "POST" }),
  resumeMonitor: (id: string) =>
    request<MonitorSchedule>(`/api/monitoring/${id}/resume`, { method: "POST" }),
  revokeMonitor: (id: string) =>
    request<MonitorSchedule>(`/api/monitoring/${id}/revoke`, { method: "POST" }),
  deleteMonitor: (id: string) => request<void>(`/api/monitoring/${id}`, { method: "DELETE" }),
  runMonitor: (id: string) =>
    request<{ started: boolean; scan_id?: string; status?: string; detail?: string }>(
      `/api/monitoring/${id}/run`,
      { method: "POST" },
    ),
  monitorHistory: (id: string) => request<Record<string, unknown>>(`/api/monitoring/${id}/history`),

  audit: (params: { limit?: number; event?: string } = {}) =>
    request<AuditList>(`/api/audit${toQuery(params)}`),
  settings: () => request<EffectiveSettings>("/api/settings"),

  reportUrl: (scanId: string, format: "html" | "pdf", download = false) =>
    `${BASE}/api/scans/${scanId}/report/${format}${download ? "?download=true" : ""}`,
};
