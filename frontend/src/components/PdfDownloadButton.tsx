import { useState } from "react";
import { downloadReportPdf } from "../lib/share";
import { Icon } from "./ui";

export interface PdfDownloadResult {
  ok: boolean;
  message: string;
}

interface Props {
  scanId: string;
  label?: string;
  className?: string;
  onResult?: (result: PdfDownloadResult) => void;
}

/**
 * Download a report PDF through a blob, with a direct-navigation fallback.
 *
 * A plain link can be ignored by browsers or extensions that treat PDFs as
 * inline documents. Fetching the file and saving it through an anchor with the
 * `download` attribute gives a predictable file download and lets the UI show
 * a real success or error message.
 */
export default function PdfDownloadButton({
  scanId,
  label = "Download PDF",
  className = "btn-secondary",
  onResult,
}: Props) {
  const [busy, setBusy] = useState(false);

  async function handleClick() {
    if (busy) return;
    setBusy(true);
    try {
      const outcome = await downloadReportPdf(scanId);
      onResult?.({
        ok: true,
        message:
          outcome === "blob"
            ? "PDF downloaded. Check your browser's downloads."
            : "PDF download started. If nothing happens, open the report link in a new tab.",
      });
    } catch (cause) {
      onResult?.({
        ok: false,
        message:
          cause instanceof Error
            ? cause.message
            : "The PDF could not be downloaded. Open the HTML report or try again.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <button type="button" className={className} onClick={handleClick} disabled={busy}>
      <Icon name="download" className="h-4 w-4" />
      {busy ? "Preparing PDF…" : label}
    </button>
  );
}
