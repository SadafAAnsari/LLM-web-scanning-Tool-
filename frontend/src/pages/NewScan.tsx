import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import clsx from "clsx";
import { api } from "../lib/api";
import { isAutoPdfEnabled, queuePdfDownload, setAutoPdfEnabled } from "../lib/autoDownload";
import type { AppConfig, ScanDepth, ScanMode } from "../lib/types";
import { ErrorBlock, Icon, LoadingBlock, Notice, Panel } from "../components/ui";

const CUSTOM_TARGET_ID = "custom";

const PRIVATE_HOST_SUFFIXES = [".local", ".localhost", ".internal", ".home", ".lan", ".corp", ".intranet"];
const PRIVATE_HOST_NAMES = new Set(["localhost", "localhost.localdomain", "ip6-localhost"]);

/** Best-effort display-only private-address hint. The backend is the authority. */
function looksPrivate(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (PRIVATE_HOST_NAMES.has(host) || PRIVATE_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
    return true;
  }
  if (host.startsWith("[")) {
    const inner = host.slice(1, -1);
    return inner === "::1" || inner.startsWith("fc") || inner.startsWith("fd") || inner.startsWith("fe80");
  }
  const octets = host.split(".").map(Number);
  if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return !host.includes(".");
  }
  const [first, second] = octets;
  return (
    first === 0 ||
    first === 10 ||
    first === 127 ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168)
  );
}

interface CustomPreview {
  url: string;
  netloc: string;
  path: string;
  port: number;
  isPrivate: boolean;
}

/** Best-effort display-only normalisation of host, port and path prefix. */
function previewTarget(value: string): CustomPreview | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const withScheme = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  try {
    const url = new URL(withScheme);
    if (!url.hostname) return null;
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    const defaultPort = url.protocol === "https:" ? 443 : 80;
    const port = url.port ? Number(url.port) : defaultPort;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    const rawPath = url.pathname || "/";
    const path = rawPath.length > 1 ? rawPath.replace(/\/+$/, "") : "/";
    const netloc = port === defaultPort ? url.hostname : `${url.hostname}:${port}`;
    return {
      url: `${url.protocol}//${netloc}${path}`,
      netloc,
      path,
      port,
      isPrivate: looksPrivate(url.hostname),
    };
  } catch {
    return null;
  }
}

export default function NewScan() {
  const navigate = useNavigate();
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [targetId, setTargetId] = useState("");
  const [customUrl, setCustomUrl] = useState("");
  const [mode, setMode] = useState<ScanMode>("passive");
  const [depth, setDepth] = useState<ScanDepth>("standard");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const [authOpen, setAuthOpen] = useState(false);
  const [authChecked, setAuthChecked] = useState(false);
  const [autoPdf, setAutoPdf] = useState(() => isAutoPdfEnabled());

  useEffect(() => {
    let active = true;
    api
      .config()
      .then((payload) => {
        if (!active) return;
        setConfig(payload);
        setTargetId(payload.targets[0]?.id ?? "");
        setMode(payload.zap_available ? "passive" : "checks_only");
      })
      .catch((cause: unknown) => {
        if (active) setLoadError(cause instanceof Error ? cause.message : "Failed to load configuration");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!authOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !submitting) closeAuthDialog();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [authOpen, submitting]);

  const isCustom = targetId === CUSTOM_TARGET_ID;
  const customAllowed = config?.custom_targets_allowed ?? false;
  const privateAllowed = config?.private_targets_allowed ?? false;
  const selectedTarget = config?.targets.find((target) => target.id === targetId);
  const selectedMode = config?.modes.find((entry) => entry.id === mode);
  const zapBlocked = Boolean(selectedMode?.requires_zap && !config?.zap_available);
  const customPreview = useMemo(() => previewTarget(customUrl), [customUrl]);
  const privateBlocked = isCustom && Boolean(customPreview?.isPrivate) && !privateAllowed;

  if (loading) return <LoadingBlock message="Loading scan configuration…" />;
  if (loadError) return <ErrorBlock message={loadError} />;
  if (!config) return null;

  const displayUrl = isCustom
    ? customPreview?.url ?? (customUrl.trim() || "not entered")
    : selectedTarget?.display_url ?? "—";
  const targetLabel = isCustom
    ? customPreview
      ? `Custom website: ${customPreview.netloc}`
      : "Custom website"
    : selectedTarget?.label ?? "—";
  const safePaths = isCustom ? [customPreview?.path ?? "/"] : selectedTarget?.approved_paths ?? [];

  const openAuthDialog = () => {
    if (zapBlocked || submitting) return;
    if (isCustom && !customUrl.trim()) {
      setSubmitError("Enter the website domain or URL you are authorised to scan.");
      return;
    }
    if (privateBlocked) {
      setSubmitError(
        "Private, loopback and link-local targets are disabled on this server. An administrator must set ALLOW_PRIVATE_TARGETS=true.",
      );
      return;
    }
    setSubmitError(null);
    setAuthChecked(false);
    setAuthOpen(true);
  };

  const closeAuthDialog = () => {
    if (submitting) return;
    setAuthOpen(false);
    setAuthChecked(false);
  };

  const confirmStart = async () => {
    if (!authChecked || !targetId || zapBlocked || submitting) return;
    setSubmitting(true);
    setSubmitError(null);
    try {
      const scan = await api.createScan({
        target_id: targetId,
        mode,
        depth,
        target_url: isCustom ? customUrl.trim() : null,
        authorization_confirmed: true,
      });
      if (autoPdf) queuePdfDownload(scan.id, targetLabel);
      navigate(`/scans/${scan.id}`);
    } catch (cause) {
      setSubmitError(cause instanceof Error ? cause.message : "Could not start the scan");
      setAuthOpen(false);
      setAuthChecked(false);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <Notice tone="warning" title="Authorisation is mandatory">
        You may scan the bundled OWASP Juice Shop lab, or any website that you own or have explicit written
        permission to test — including custom ports, a path prefix or a public IP address. Scanning systems
        without authorisation is unlawful in most jurisdictions. Every scan is passive and non-destructive: no
        exploitation, brute force or attack payloads are sent.
      </Notice>

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <Panel
            title="1. Target"
            description="Choose the bundled lab or enter an authorised website"
          >
            <div className="space-y-3">
              {config.targets.map((target) => (
                <label
                  key={target.id}
                  className={clsx(
                    "flex cursor-pointer gap-3 rounded-xl border p-4 transition",
                    targetId === target.id
                      ? "border-sky-500 bg-sky-50/70 ring-2 ring-sky-500/20 dark:bg-sky-500/10"
                      : "border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600",
                  )}
                >
                  <input
                    type="radio"
                    name="target"
                    className="mt-1 h-4 w-4 accent-sky-600"
                    value={target.id}
                    checked={targetId === target.id}
                    onChange={() => setTargetId(target.id)}
                  />
                  <span className="min-w-0">
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900 dark:text-white">{target.label}</span>
                      <code className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                        {target.display_url}
                      </code>
                      <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                        bundled lab
                      </span>
                    </span>
                    <span className="mt-1 block text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                      {target.description}
                    </span>
                    <span className="mt-2 block text-[11px] text-slate-500 dark:text-slate-400">
                      Resolved internally as <code className="font-mono">{target.internal_url}</code>
                    </span>
                  </span>
                </label>
              ))}

              {customAllowed ? (
                <div
                  onClick={() => setTargetId(CUSTOM_TARGET_ID)}
                  className={clsx(
                    "rounded-xl border p-4 transition",
                    isCustom
                      ? "border-sky-500 bg-sky-50/70 ring-2 ring-sky-500/20 dark:bg-sky-500/10"
                      : "border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600",
                  )}
                >
                  <div className="flex gap-3">
                    <input
                      id="custom-target-radio"
                      type="radio"
                      name="target"
                      className="mt-1 h-4 w-4 accent-sky-600"
                      value={CUSTOM_TARGET_ID}
                      checked={isCustom}
                      onChange={() => setTargetId(CUSTOM_TARGET_ID)}
                    />
                    <div className="min-w-0 flex-1">
                      <label
                        htmlFor="custom-target-radio"
                        className="flex cursor-pointer flex-wrap items-center gap-2"
                      >
                        <span className="text-sm font-semibold text-slate-900 dark:text-white">
                          Your authorised website
                        </span>
                        <span className="chip bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300">
                          authorisation required
                        </span>
                      </label>
                      <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                        Enter a domain or URL you are authorised to test, for example{" "}
                        <code className="font-mono">example.com</code>,{" "}
                        <code className="font-mono">https://example.com:8443/admin</code> or a public IP. The
                        scanner keeps exactly one host, port and path prefix in scope. Query strings, fragments,
                        credentials and cloud-metadata addresses are always rejected.
                      </p>
                      <label className="label mt-3" htmlFor="custom-target-url">
                        Website domain or URL
                      </label>
                      <input
                        id="custom-target-url"
                        type="text"
                        inputMode="url"
                        autoComplete="off"
                        spellCheck={false}
                        className="input"
                        placeholder="example.com or https://example.com:8443/admin"
                        value={customUrl}
                        onFocus={() => setTargetId(CUSTOM_TARGET_ID)}
                        onChange={(event) => {
                          setTargetId(CUSTOM_TARGET_ID);
                          setCustomUrl(event.target.value);
                          setSubmitError(null);
                        }}
                      />
                      <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                        {customPreview ? (
                          <>
                            Will be scanned as <code className="font-mono">{customPreview.url}</code>. Port{" "}
                            {customPreview.port} and path prefix{" "}
                            <code className="font-mono">{customPreview.path}</code> are in scope.
                          </>
                        ) : (
                          "Bare domains default to https://. The whole site is in scope unless you add a path prefix."
                        )}
                      </p>
                      {customPreview?.isPrivate ? (
                        <p
                          className={clsx(
                            "mt-2 rounded-lg border p-2 text-[11px] leading-relaxed",
                            privateAllowed
                              ? "border-amber-300/70 bg-amber-50 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-100"
                              : "border-rose-300/70 bg-rose-50 text-rose-800 dark:border-rose-900/60 dark:bg-rose-950/30 dark:text-rose-200",
                          )}
                        >
                          {privateAllowed
                            ? "Private-target mode is enabled on this server. Confirm that this staging host is yours before scanning; cloud-metadata addresses remain blocked."
                            : "This looks like a private, loopback or internal host. It is disabled unless an administrator sets ALLOW_PRIVATE_TARGETS=true."}
                        </p>
                      ) : null}
                    </div>
                  </div>
                </div>
              ) : (
                <Notice tone="info" title="Custom targets are disabled">
                  This server only allows the bundled lab. An administrator can enable custom websites with{" "}
                  <code className="font-mono">ALLOW_CUSTOM_TARGETS=true</code>.
                </Notice>
              )}
            </div>
          </Panel>

          <Panel title="2. Scan mode" description="Both modes are passive and non-destructive">
            <div className="space-y-3">
              {config.modes.map((entry) => {
                const blocked = entry.requires_zap && !config.zap_available;
                return (
                  <label
                    key={entry.id}
                    className={clsx(
                      "flex cursor-pointer gap-3 rounded-xl border p-4 transition",
                      mode === entry.id
                        ? "border-sky-500 bg-sky-50/70 ring-2 ring-sky-500/20 dark:bg-sky-500/10"
                        : "border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600",
                      blocked && "opacity-80",
                    )}
                  >
                    <input
                      type="radio"
                      name="mode"
                      className="mt-1 h-4 w-4 accent-sky-600"
                      value={entry.id}
                      checked={mode === entry.id}
                      onChange={() => setMode(entry.id)}
                    />
                    <span className="min-w-0">
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900 dark:text-white">{entry.label}</span>
                        <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                          {entry.requires_zap ? "requires ZAP" : "no ZAP"}
                        </span>
                        {blocked ? (
                          <span className="chip bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:text-amber-300">
                            ZAP unavailable
                          </span>
                        ) : null}
                      </span>
                      <span className="mt-1 block text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                        {entry.description}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </Panel>

          <Panel
            title="3. Scan depth"
            description="Both depths stay inside the same wall-clock budget and send no attack payloads"
          >
            <div className="space-y-3">
              {(
                [
                  {
                    id: "standard" as const,
                    label: "Standard",
                    chip: "fast",
                    description:
                      "Bounded crawl of the target, well-known files and deterministic checks. Best for a quick, repeatable result.",
                  },
                  {
                    id: "deep" as const,
                    label: "Deep discovery",
                    chip: "wider coverage",
                    description:
                      "Deeper crawl plus JavaScript bundle analysis, a curated endpoint list, a full endpoint/parameter inventory and a CORS probe. Still passive and inside the time budget.",
                  },
                ]
              ).map((entry) => (
                <label
                  key={entry.id}
                  className={clsx(
                    "flex cursor-pointer gap-3 rounded-xl border p-4 transition",
                    depth === entry.id
                      ? "border-sky-500 bg-sky-50/70 ring-2 ring-sky-500/20 dark:bg-sky-500/10"
                      : "border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600",
                  )}
                >
                  <input
                    type="radio"
                    name="depth"
                    className="mt-1 h-4 w-4 accent-sky-600"
                    value={entry.id}
                    checked={depth === entry.id}
                    onChange={() => setDepth(entry.id)}
                  />
                  <span className="min-w-0">
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900 dark:text-white">
                        {entry.label}
                      </span>
                      <span className="chip bg-slate-500/10 text-slate-600 ring-slate-500/30 dark:text-slate-300">
                        {entry.chip}
                      </span>
                    </span>
                    <span className="mt-1 block text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                      {entry.description}
                    </span>
                  </span>
                </label>
              ))}
            </div>
          </Panel>

          <Panel title="4. Authorisation" description="A confirmation dialog opens before the scan is queued">
            <div className="flex items-start gap-3 rounded-lg border border-amber-300/70 bg-amber-50 p-4 text-sm leading-relaxed text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-100">
              <Icon name="alert" className="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                When you press <strong>Start passive scan</strong>, a warning dialog asks you to confirm that you
                hold full authorisation for <strong>{displayUrl}</strong>. The scan cannot start unless you tick the
                confirmation. The backend independently rejects any custom target without that attestation.
              </span>
            </div>
          </Panel>
        </div>

        <div className="space-y-6">
          <Panel title="Scope summary">
            <dl className="space-y-2 text-sm">
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Target kind</dt>
                <dd className="text-right font-medium text-slate-800 dark:text-slate-100">
                  {isCustom ? "Authorised website" : "Bundled lab"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Target</dt>
                <dd className="text-right font-medium text-slate-800 dark:text-slate-100">{targetLabel}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">URL</dt>
                <dd className="break-all text-right font-mono text-xs text-slate-800 dark:text-slate-100">
                  {displayUrl}
                </dd>
              </div>
              {isCustom ? (
                <>
                  <div className="flex justify-between gap-3">
                    <dt className="text-slate-500 dark:text-slate-400">Port</dt>
                    <dd className="font-mono text-xs text-slate-800 dark:text-slate-100">
                      {customPreview?.port ?? "—"}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-slate-500 dark:text-slate-400">Path prefix</dt>
                    <dd className="break-all text-right font-mono text-xs text-slate-800 dark:text-slate-100">
                      {customPreview?.path ?? "/"}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-slate-500 dark:text-slate-400">Private targets</dt>
                    <dd className="text-right text-xs font-medium text-slate-800 dark:text-slate-100">
                      {privateAllowed ? "Allowed by server" : "Blocked by server"}
                    </dd>
                  </div>
                </>
              ) : null}
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Depth</dt>
                <dd className="text-right text-xs font-medium text-slate-800 dark:text-slate-100">
                  {depth === "deep" ? "Deep discovery" : "Standard"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Authorisation</dt>
                <dd className="text-right text-xs font-medium text-amber-700 dark:text-amber-300">
                  Confirmed in start dialog
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Network mode</dt>
                <dd className="font-mono text-xs text-slate-800 dark:text-slate-100">{config.lab_network_mode}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Max requests</dt>
                <dd className="text-slate-800 dark:text-slate-100">{config.limits.max_requests}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Crawl depth</dt>
                <dd className="text-slate-800 dark:text-slate-100">{config.limits.crawl_depth}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Time limit</dt>
                <dd className="text-slate-800 dark:text-slate-100">{config.limits.max_duration_seconds}s</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Concurrency</dt>
                <dd className="text-slate-800 dark:text-slate-100">{config.limits.max_concurrency}</dd>
              </div>
            </dl>
            <div className="mt-4 border-t border-slate-200 pt-3 dark:border-slate-800">
              <p className="section-label">Safe paths checked</p>
              <ul className="mt-1 space-y-1">
                {safePaths.map((path) => (
                  <li key={path} className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                    GET {path}
                  </li>
                ))}
              </ul>
            </div>
          </Panel>

          <Panel title="AI analysis" description="Optional local triage">
            <div className="flex items-center gap-2 text-sm">
              <span
                className={clsx("h-2 w-2 rounded-full", config.ai_available ? "bg-emerald-500" : "bg-amber-500")}
              />
              <span className="font-medium text-slate-800 dark:text-slate-100">
                {config.ai_available ? "Available" : "Unavailable"}
              </span>
              <span className="ml-auto font-mono text-[11px] text-slate-500 dark:text-slate-400">
                {config.ai_model}
              </span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              {config.ai_detail ??
                "If the model is unavailable, the scan still completes and conventional findings remain fully usable."}
            </p>
          </Panel>

          <Panel title="Report delivery" description="Optional automatic PDF download">
            <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-700">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 shrink-0 accent-sky-600"
                checked={autoPdf}
                onChange={(event) => {
                  setAutoPdf(event.target.checked);
                  setAutoPdfEnabled(event.target.checked);
                }}
              />
              <span>
                <span className="block font-semibold text-slate-800 dark:text-slate-100">
                  Download the PDF report automatically when this scan completes
                </span>
                <span className="mt-1 block text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                  The preference is saved in this browser. While any SENTINELAI page remains open, the scanner
                  waits for this scan and downloads the PDF once. Failed or cancelled scans are not downloaded.
                </span>
              </span>
            </label>
            <p className="mt-2 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
              If you close the browser before the scan finishes, open <strong>Reports</strong> afterwards to
              download the same PDF manually. Scans started by a schedule have no browser to download to.
            </p>
          </Panel>

          {zapBlocked ? (
            <Notice tone="warning" title="Passive ZAP mode unavailable">
              The backend cannot reach OWASP ZAP ({config.zap_available ? "unexpected" : "not available"}). Start
              the lab with <code className="font-mono">docker compose up -d</code>, or choose{" "}
              <strong>Configuration checks only</strong> to run the deterministic Python checks without ZAP.
            </Notice>
          ) : null}

          {privateBlocked ? (
            <Notice tone="warning" title="Private targets are disabled">
              This server rejects private, loopback and link-local addresses. An administrator can allow them with{" "}
              <code className="font-mono">ALLOW_PRIVATE_TARGETS=true</code> when the target is your own staging
              system. Cloud-metadata addresses stay blocked in every configuration.
            </Notice>
          ) : null}

          {submitError && !authOpen ? <ErrorBlock title="Scan not started" message={submitError} /> : null}

          <div className="space-y-2">
            <button
              type="button"
              className="btn-primary w-full py-2.5"
              disabled={!targetId || zapBlocked || privateBlocked || submitting}
              onClick={openAuthDialog}
            >
              {submitting ? "Starting…" : "Start passive scan"}
              <Icon name="arrowRight" className="h-4 w-4" />
            </button>
            <Link to="/scans" className="btn-secondary w-full">
              View scan history
            </Link>
            <p className="text-center text-[11px] text-slate-500 dark:text-slate-400">
              One scan runs at a time in this release to keep the lab usable on modest hardware.
            </p>
          </div>
        </div>
      </div>

      {authOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-sm"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) closeAuthDialog();
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="authorisation-dialog-title"
            aria-describedby="authorisation-dialog-description"
            className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-700 dark:bg-ink-850"
          >
            <div className="flex items-start gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300">
                <Icon name="alert" className="h-5 w-5" />
              </span>
              <div className="min-w-0">
                <h2
                  id="authorisation-dialog-title"
                  className="text-lg font-semibold text-slate-900 dark:text-white"
                >
                  Authorisation confirmation required
                </h2>
                <p id="authorisation-dialog-description" className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                  Read this warning before the scan starts.
                </p>
              </div>
            </div>

            <div className="mt-4 space-y-3 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              <p>
                You are about to run a <strong>passive vulnerability scan</strong> against:
              </p>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-slate-900/40">
                <p className="break-all font-mono text-xs text-slate-800 dark:text-slate-100">{displayUrl}</p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{targetLabel}</p>
              </div>
              <p>
                Only proceed if you <strong>own this website</strong> or hold{" "}
                <strong>explicit written permission</strong> from its owner to test it. Unauthorised scanning may
                violate computer-misuse laws, terms of service and privacy regulations, even when the scan is
                passive.
              </p>
              <ul className="list-disc space-y-1 pl-5 text-xs text-slate-600 dark:text-slate-400">
                <li>The scan crawls the target and inspects HTTP responses. It sends no exploit or attack payloads.</li>
                <li>It does not bypass authentication, brute force credentials or modify data.</li>
                <li>Results are observations, not proof that the site is secure or vulnerable.</li>
                <li>
                  {isCustom
                    ? privateAllowed
                      ? "Only one host, port and path prefix is in scope. Private/loopback targets are enabled on this server; cloud-metadata addresses remain blocked."
                      : "Only one public host, port and path prefix is in scope. Private, loopback, internal and cloud-metadata addresses are rejected."
                    : "Only the bundled lab origin is in scope. No other host is contacted."}
                </li>
              </ul>
            </div>

            <label className="mt-5 flex items-start gap-3 rounded-lg border border-amber-300/70 bg-amber-50 p-3 text-sm leading-relaxed text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-100">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 shrink-0 accent-amber-600"
                checked={authChecked}
                onChange={(event) => setAuthChecked(event.target.checked)}
              />
              <span>
                I confirm that I have <strong>full authorisation</strong> to test this website, that I understand
                the scan is passive and non-destructive, and that I accept responsibility for this scan.
              </span>
            </label>

            {submitError ? (
              <div className="mt-4">
                <ErrorBlock title="Scan not started" message={submitError} />
              </div>
            ) : null}

            <div className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
              <button type="button" className="btn-secondary" onClick={closeAuthDialog} disabled={submitting}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={confirmStart}
                disabled={!authChecked || submitting}
              >
                {submitting ? "Starting…" : "Confirm and start scan"}
                <Icon name="shield" className="h-4 w-4" />
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
