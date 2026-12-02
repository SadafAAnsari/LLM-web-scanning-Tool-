import { api } from "./api";

export const AUTO_PDF_KEY = "sentinelai.autoPdf";
export const PENDING_PDF_KEY = "sentinelai.pendingPdf";
export const PENDING_PDF_EVENT = "sentinelai:pending-pdf-changed";

const MAX_PENDING_AGE_MS = 24 * 60 * 60 * 1000;

export interface PendingPdfDownload {
  scanId: string;
  label: string;
  queuedAt: number;
}

function safeStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

/** Auto-download defaults to on; the operator can opt out per browser. */
export function isAutoPdfEnabled(): boolean {
  const storage = safeStorage();
  if (!storage) return true;
  const raw = storage.getItem(AUTO_PDF_KEY);
  return raw === null ? true : raw === "true";
}

export function setAutoPdfEnabled(enabled: boolean): void {
  const storage = safeStorage();
  if (!storage) return;
  storage.setItem(AUTO_PDF_KEY, String(enabled));
  window.dispatchEvent(new CustomEvent(PENDING_PDF_EVENT));
}

export function readPendingPdf(): PendingPdfDownload[] {
  const storage = safeStorage();
  if (!storage) return [];
  try {
    const raw = storage.getItem(PENDING_PDF_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const now = Date.now();
    return parsed
      .filter((item): item is PendingPdfDownload => {
        if (!item || typeof item !== "object") return false;
        const candidate = item as Partial<PendingPdfDownload>;
        return (
          typeof candidate.scanId === "string" &&
          candidate.scanId.length > 0 &&
          typeof candidate.queuedAt === "number" &&
          now - candidate.queuedAt < MAX_PENDING_AGE_MS
        );
      })
      .map((item) => ({ ...item, label: item.label || "Authorised scan" }));
  } catch {
    return [];
  }
}

function writePending(items: PendingPdfDownload[]): void {
  const storage = safeStorage();
  if (!storage) return;
  if (items.length) storage.setItem(PENDING_PDF_KEY, JSON.stringify(items));
  else storage.removeItem(PENDING_PDF_KEY);
  window.dispatchEvent(new CustomEvent(PENDING_PDF_EVENT));
}

export function queuePdfDownload(scanId: string, label: string): void {
  if (!scanId) return;
  const items = readPendingPdf().filter((item) => item.scanId !== scanId);
  items.push({ scanId, label, queuedAt: Date.now() });
  writePending(items);
}

export function removePendingPdf(scanId: string): void {
  writePending(readPendingPdf().filter((item) => item.scanId !== scanId));
}

/**
 * Trigger the existing authenticated report endpoint as a browser download.
 * The backend sets Content-Disposition: attachment when download=true.
 */
export function startPdfDownload(scanId: string): void {
  const link = document.createElement("a");
  link.href = api.reportUrl(scanId, "pdf", true);
  link.download = `sentinelai-report-${scanId.slice(0, 8)}.pdf`;
  link.rel = "noopener";
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  link.remove();
}
