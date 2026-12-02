import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import {
  PENDING_PDF_EVENT,
  isAutoPdfEnabled,
  readPendingPdf,
  removePendingPdf,
  startPdfDownload,
} from "../lib/autoDownload";
import { Icon } from "./ui";

const POLL_MS = 4000;
const TOAST_MS = 7000;

type ToastTone = "success" | "info" | "warning";

interface Toast {
  tone: ToastTone;
  message: string;
}

const TONE_CLASS: Record<ToastTone, string> = {
  success:
    "border-emerald-300/70 bg-emerald-50 text-emerald-900 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-100",
  info: "border-sky-300/70 bg-sky-50 text-sky-900 dark:border-sky-800/70 dark:bg-sky-950/40 dark:text-sky-100",
  warning:
    "border-amber-300/70 bg-amber-50 text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100",
};

/**
 * Global watcher for automatically downloaded PDF reports.
 *
 * It only polls scans the operator queued in this browser after starting a
 * scan, so it never downloads reports for every scan in the database. A scan is
 * removed from the queue before the download starts, which prevents duplicate
 * downloads if the watcher ticks twice or the page is reloaded.
 */
export default function AutoPdfWatcher() {
  const [toast, setToast] = useState<Toast | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);

  useEffect(() => {
    let disposed = false;
    let timer: number | undefined;
    let running = false;

    const show = (tone: ToastTone, message: string) => {
      if (disposed) return;
      setToast({ tone, message });
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
      toastTimer.current = window.setTimeout(() => {
        if (!disposed) setToast(null);
      }, TOAST_MS);
    };

    const schedule = (delay = POLL_MS) => {
      if (disposed) return;
      if (timer) window.clearTimeout(timer);
      timer = window.setTimeout(tick, delay);
    };

    const tick = async () => {
      if (disposed || running) return;
      running = true;
      try {
        const pending = isAutoPdfEnabled() ? readPendingPdf() : [];
        for (const item of pending) {
          if (disposed) return;
          try {
            const scan = await api.getScan(item.scanId);
            if (scan.status === "completed") {
              // Remove first so a reload or overlapping tick cannot download twice.
              removePendingPdf(item.scanId);
              startPdfDownload(item.scanId);
              show(
                "success",
                `PDF report downloaded automatically for scan ${item.scanId.slice(0, 8)}.`,
              );
            } else if (scan.status === "failed" || scan.status === "cancelled") {
              removePendingPdf(item.scanId);
              show(
                "warning",
                `Scan ${item.scanId.slice(0, 8)} ${scan.status}; no PDF report was downloaded.`,
              );
            }
          } catch {
            // Keep the item queued: the API may be restarting. The 24-hour cap
            // in readPendingPdf prevents an abandoned entry from living forever.
          }
        }
      } finally {
        running = false;
        schedule();
      }
    };

    const onPendingChanged = () => {
      if (isAutoPdfEnabled() && readPendingPdf().length) {
        show("info", "Auto-download enabled: the PDF will download when the scan completes.");
      }
      schedule(150);
    };

    window.addEventListener(PENDING_PDF_EVENT, onPendingChanged);
    tick();

    return () => {
      disposed = true;
      if (timer) window.clearTimeout(timer);
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
      window.removeEventListener(PENDING_PDF_EVENT, onPendingChanged);
    };
  }, []);

  if (!toast) return null;

  return (
    <div
      className="pointer-events-none fixed bottom-4 right-4 z-[60] w-full max-w-sm px-4 sm:px-0"
      role="status"
      aria-live="polite"
    >
      <div
        className={`pointer-events-auto flex items-start gap-3 rounded-xl border px-4 py-3 text-sm shadow-lg ${TONE_CLASS[toast.tone]}`}
      >
        <Icon name={toast.tone === "success" ? "download" : "alert"} className="mt-0.5 h-4 w-4 shrink-0" />
        <span className="leading-relaxed">{toast.message}</span>
        <button
          type="button"
          className="ml-auto shrink-0 rounded px-1 text-xs opacity-70 hover:opacity-100"
          onClick={() => setToast(null)}
          aria-label="Dismiss notification"
        >
          ×
        </button>
      </div>
    </div>
  );
}
