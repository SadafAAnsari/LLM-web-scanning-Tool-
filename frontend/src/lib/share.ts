import type { Scan } from "./types";
import { api } from "./api";
import { formatDate, shortId } from "./format";

export type NativeShareOutcome = "shared" | "cancelled" | "unsupported";

export interface ShareChannel {
  id: "email" | "gmail" | "whatsapp" | "facebook" | "linkedin" | "x" | "telegram";
  label: string;
  description: string;
  href: string;
}

/** Absolute report URL in the browser; respects the configured API base. */
export function reportLink(
  scanId: string,
  format: "html" | "pdf" = "html",
  download = false,
): string {
  const path = api.reportUrl(scanId, format, download);
  if (typeof window === "undefined") return path;
  return new URL(path, window.location.origin).toString();
}

export type PdfDownloadOutcome = "blob" | "direct";

/**
 * Download the generated PDF in a way that works even when a browser refuses
 * to save a plain navigation response.
 *
 * The PDF is fetched as a blob and handed to a temporary anchor with the
 * `download` attribute, which forces a save dialog/file instead of opening a
 * PDF viewer. If fetching is blocked (for example by an unusual proxy), the
 * browser is sent to the endpoint directly, which still returns
 * `Content-Disposition: attachment`.
 */
export async function downloadReportPdf(scanId: string): Promise<PdfDownloadOutcome> {
  const url = reportLink(scanId, "pdf", true);
  const filename = `sentinelai-${shortId(scanId)}-report.pdf`;

  const clickDownload = (href: string) => {
    const link = document.createElement("a");
    link.href = href;
    link.download = filename;
    link.rel = "noopener";
    link.style.display = "none";
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  try {
    let response: Response;
    try {
      response = await fetch(url, { credentials: "same-origin", cache: "no-store" });
    } catch {
      // Fetch can be blocked by a proxy or extension. A direct navigation
      // still uses Content-Disposition: attachment.
      clickDownload(url);
      return "direct";
    }

    if (!response.ok) {
      throw new Error(`The PDF request failed with HTTP ${response.status}.`);
    }
    const contentType = response.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().includes("pdf")) {
      throw new Error("The server did not return a PDF. Open the HTML report instead.");
    }
    const blob = await response.blob();
    if (!blob.size) throw new Error("The server returned an empty PDF.");

    const objectUrl = URL.createObjectURL(blob);
    try {
      clickDownload(objectUrl);
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 10_000);
    }
    return "blob";
  } catch (error) {
    throw error instanceof Error ? error : new Error("The PDF could not be downloaded.");
  }
}

/**
 * Summary-only text: counts, scan identity and a link. It deliberately does
 * not include evidence, headers, cookies or any value from a finding.
 */
export function buildShareText(scan: Scan): string {
  const counts = scan.severity_counts;
  return [
    `SENTINELAI security assessment - ${scan.target_label}`,
    `Scan ${shortId(scan.id)} (${scan.mode}) finished ${formatDate(scan.finished_at)}`,
    `Findings: ${scan.findings_total} total - Critical ${counts.critical}, High ${counts.high}, ` +
      `Medium ${counts.medium}, Low ${counts.low}, Informational ${counts.informational}`,
    `Report: ${reportLink(scan.id)}`,
    "Passive assessment only. A clean report is not a security certificate; " +
      "open the report for scope, evidence and limitations.",
  ].join("\n");
}

export function shareChannels(scan: Scan): ShareChannel[] {
  const url = reportLink(scan.id);
  const text = buildShareText(scan);
  const subject = `SENTINELAI report - ${scan.target_label} (${shortId(scan.id)})`;
  const encodedText = encodeURIComponent(text);
  const encodedSubject = encodeURIComponent(subject);
  const encodedUrl = encodeURIComponent(url);
  return [
    {
      id: "email",
      label: "Email",
      description: "Open your default mail app with a prepared summary",
      href: `mailto:?subject=${encodedSubject}&body=${encodedText}`,
    },
    {
      id: "gmail",
      label: "Gmail",
      description: "Compose in Gmail (requires a signed-in browser)",
      href: `https://mail.google.com/mail/?view=cm&fs=1&su=${encodedSubject}&body=${encodedText}`,
    },
    {
      id: "whatsapp",
      label: "WhatsApp",
      description: "Share the summary through WhatsApp",
      href: `https://wa.me/?text=${encodedText}`,
    },
    {
      id: "facebook",
      label: "Facebook",
      description: "Open the Facebook share dialog for the report link",
      href: `https://www.facebook.com/sharer/sharer.php?u=${encodedUrl}`,
    },
    {
      id: "linkedin",
      label: "LinkedIn",
      description: "Share the report link on LinkedIn",
      href: `https://www.linkedin.com/sharing/share-offsite/?url=${encodedUrl}`,
    },
    {
      id: "x",
      label: "X",
      description: "Compose a post with the summary and report link",
      href: `https://twitter.com/intent/tweet?text=${encodedText}&url=${encodedUrl}`,
    },
    {
      id: "telegram",
      label: "Telegram",
      description: "Share through Telegram",
      href: `https://t.me/share/url?url=${encodedUrl}&text=${encodeURIComponent(subject)}`,
    },
  ];
}

export async function copyShareText(scan: Scan): Promise<void> {
  await navigator.clipboard.writeText(buildShareText(scan));
}

function isAbort(error: unknown): boolean {
  return error instanceof DOMException
    ? error.name === "AbortError"
    : error instanceof Error && error.name === "AbortError";
}

/**
 * Use the operating system share sheet, preferring the actual PDF file.
 *
 * The PDF is fetched into memory and passed as a File where the browser
 * supports file sharing (mobile browsers and some desktop builds). Otherwise
 * the text and link are shared. Nothing is uploaded by SENTINELAI itself: the
 * chosen app or website receives the content.
 */
export async function shareNative(scan: Scan): Promise<NativeShareOutcome> {
  if (typeof navigator === "undefined" || !navigator.share) return "unsupported";

  const title = `SENTINELAI report - ${scan.target_label} (${shortId(scan.id)})`;
  const text = buildShareText(scan);

  try {
    const response = await fetch(reportLink(scan.id, "pdf"));
    if (response.ok) {
      const blob = await response.blob();
      const file = new File([blob], `sentinelai-${shortId(scan.id)}-report.pdf`, {
        type: "application/pdf",
      });
      if (navigator.canShare?.({ files: [file] })) {
        await navigator.share({ files: [file], title, text });
        return "shared";
      }
    }
  } catch (error) {
    if (isAbort(error)) return "cancelled";
    // A failed PDF fetch falls back to sharing the text and link.
  }

  try {
    await navigator.share({ title, text, url: reportLink(scan.id) });
    return "shared";
  } catch (error) {
    if (isAbort(error)) return "cancelled";
    throw error;
  }
}
