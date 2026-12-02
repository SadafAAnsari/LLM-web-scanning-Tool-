import { useEffect, useMemo, useRef, useState } from "react";
import type { Scan } from "../lib/types";
import { shortId } from "../lib/format";
import {
  copyShareText,
  downloadReportPdf,
  reportLink,
  shareChannels,
  shareNative,
} from "../lib/share";
import type { ShareChannel } from "../lib/share";
import { Icon, Notice, Panel } from "./ui";

interface Props {
  scan: Scan;
  compact?: boolean;
}

const MESSAGING_IDS = new Set<ShareChannel["id"]>(["email", "gmail", "whatsapp", "telegram"]);
const SOCIAL_IDS = new Set<ShareChannel["id"]>(["facebook", "linkedin", "x"]);

function channelIcon(channel: ShareChannel): string {
  return channel.id === "email" || channel.id === "gmail" ? "mail" : "share";
}

export default function ShareReport({ scan, compact = false }: Props) {
  const channels = useMemo(() => shareChannels(scan), [scan]);
  const messaging = channels.filter((channel) => MESSAGING_IDS.has(channel.id));
  const social = channels.filter((channel) => SOCIAL_IDS.has(channel.id));
  const [menuOpen, setMenuOpen] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const nativeAvailable = typeof navigator !== "undefined" && typeof navigator.share === "function";
  const menuId = `share-menu-${scan.id.slice(0, 8)}`;

  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setMenuOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [menuOpen]);

  async function copySummary() {
    setMenuOpen(false);
    setError(null);
    setMessage(null);
    try {
      await copyShareText(scan);
      setMessage("Summary copied. It contains counts and a link, never evidence.");
    } catch {
      setError("Clipboard access was refused. Select the message preview and copy it manually.");
    }
  }

  async function downloadPdf() {
    setMenuOpen(false);
    setPdfBusy(true);
    setError(null);
    setMessage(null);
    try {
      const outcome = await downloadReportPdf(scan.id);
      setMessage(
        outcome === "blob"
          ? "PDF downloaded. Check your browser's downloads."
          : "PDF download started. If nothing happens, use the report link in the preview below.",
      );
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "The PDF could not be downloaded. Open the HTML report or try again.",
      );
    } finally {
      setPdfBusy(false);
    }
  }

  async function nativeShare() {
    setMenuOpen(false);
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const outcome = await shareNative(scan);
      if (outcome === "shared") {
        setMessage("Shared through the operating system.");
      } else if (outcome === "unsupported") {
        setError("This browser does not expose a system share sheet. Use one of the links below.");
      }
    } catch {
      setError("The system share sheet failed. Use one of the links below instead.");
    } finally {
      setBusy(false);
    }
  }

  const menuLink = (channel: ShareChannel) => (
    <a
      key={channel.id}
      role="menuitem"
      href={channel.href}
      target={channel.id === "email" ? undefined : "_blank"}
      rel={channel.id === "email" ? undefined : "noreferrer"}
      className="flex w-full items-start gap-3 px-3 py-2 text-left text-sm text-slate-700 transition hover:bg-slate-50 dark:text-slate-200 dark:hover:bg-ink-800"
      onClick={() => setMenuOpen(false)}
    >
      <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-600 dark:bg-ink-850 dark:text-slate-300">
        <Icon name={channelIcon(channel)} className="h-4 w-4" />
      </span>
      <span className="min-w-0">
        <span className="block font-medium">{channel.label}</span>
        <span className="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">
          {channel.description}
        </span>
      </span>
    </a>
  );

  const menuButton = (
    icon: string,
    label: string,
    description: string,
    onClick: () => void,
    disabled = false,
  ) => (
    <button
      type="button"
      role="menuitem"
      className="flex w-full items-start gap-3 px-3 py-2 text-left text-sm text-slate-700 transition hover:bg-slate-50 disabled:cursor-wait disabled:opacity-60 dark:text-slate-200 dark:hover:bg-ink-800"
      onClick={onClick}
      disabled={disabled}
    >
      <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-600 dark:bg-ink-850 dark:text-slate-300">
        <Icon name={icon} className="h-4 w-4" />
      </span>
      <span className="min-w-0">
        <span className="block font-medium">{label}</span>
        <span className="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">{description}</span>
      </span>
    </button>
  );

  return (
    <Panel
      title="Share this report"
      description="One menu with every sharing option. Nothing is sent automatically."
      actions={
        <span className="chip bg-sky-500/10 text-sky-700 ring-sky-500/30 dark:text-sky-300">
          summary only, no evidence
        </span>
      }
      className={compact ? undefined : "lg:col-span-3"}
    >
      <Notice tone="warning" title="Confirm the recipient before sending">
        Reports contain security findings. Share only with the asset owner or another authorised recipient.
        These links point at <span className="font-mono">{reportLink(scan.id)}</span>, which is only reachable
        by someone who can reach this SENTINELAI host. For email to an external recipient, download the PDF and
        attach it.
      </Notice>

      <div className="mt-4 flex flex-wrap items-start gap-3">
        <div className="relative" ref={menuRef}>
          <button
            type="button"
            className="btn-primary"
            onClick={() => setMenuOpen((open) => !open)}
            aria-haspopup="menu"
            aria-expanded={menuOpen}
            aria-controls={menuId}
          >
            <Icon name="share" className="h-4 w-4" />
            Share report
            <Icon
              name="chevronDown"
              className={`h-4 w-4 transition-transform ${menuOpen ? "rotate-180" : ""}`}
            />
          </button>

          {menuOpen ? (
            <div
              id={menuId}
              role="menu"
              aria-label="Share and download options"
              className="absolute left-0 z-50 mt-2 max-h-[70vh] w-80 max-w-[calc(100vw-2rem)] overflow-y-auto rounded-xl border border-slate-200 bg-white py-1 shadow-2xl dark:border-slate-700 dark:bg-ink-900"
            >
              <p className="px-3 pb-1 pt-2 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500 dark:text-slate-400">
                Email &amp; messaging
              </p>
              {messaging.map(menuLink)}

              <p className="mt-1 border-t border-slate-200 px-3 pb-1 pt-2 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500 dark:border-slate-700 dark:text-slate-400">
                Social
              </p>
              {social.map(menuLink)}

              <p className="mt-1 border-t border-slate-200 px-3 pb-1 pt-2 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500 dark:border-slate-700 dark:text-slate-400">
                Report
              </p>
              {menuButton(
                "copy",
                "Copy summary",
                "Counts, scan id and link; no evidence",
                copySummary,
              )}
              {menuButton(
                "download",
                pdfBusy ? "Preparing PDF…" : "Download PDF",
                "Save the full report as a PDF file",
                downloadPdf,
                pdfBusy,
              )}
              {nativeAvailable
                ? menuButton(
                    "share",
                    busy ? "Opening…" : "Share file…",
                    "Use the system share sheet, attaching the PDF when supported",
                    nativeShare,
                    busy,
                  )
                : null}

              <p className="mt-1 border-t border-slate-200 px-3 py-2 text-[11px] leading-relaxed text-slate-500 dark:border-slate-700 dark:text-slate-400">
                Links open the selected app or site. SENTINELAI never sends or posts anything itself.
              </p>
            </div>
          ) : null}
        </div>

        <p className="max-w-md text-xs text-slate-500 dark:text-slate-400">
          Email, Gmail, WhatsApp, Facebook, LinkedIn, X, Telegram, copy summary, native share and PDF download
          are all inside the menu.
        </p>
      </div>

      <div className="mt-4 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
        <p className="section-label">Message preview</p>
        <p className="mt-1 break-all text-xs text-slate-600 dark:text-slate-300">
          SENTINELAI security assessment — {scan.target_label} · Scan {shortId(scan.id)} ·{" "}
          {scan.findings_total} finding(s) · {reportLink(scan.id)}
        </p>
      </div>

      {message ? (
        <Notice tone="info" title="Ready">
          {message}
        </Notice>
      ) : null}
      {error ? (
        <Notice tone="warning" title="Sharing unavailable">
          {error}
        </Notice>
      ) : null}

      <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
        Social networks may cache or publish the link. Do not share a report that contains sensitive
        infrastructure details on a public profile.
      </p>
    </Panel>
  );
}
