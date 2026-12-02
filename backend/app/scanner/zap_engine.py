"""OWASP ZAP API client.

The scanner uses ZAP in passive mode only:

1. a bounded spider crawl of the approved base URL,
2. wait for ZAP's passive scanner to process the crawled messages,
3. read the resulting alerts.

No active-scan endpoint is called anywhere in this project. The ZAP API is
reachable only on the internal Compose network (``zap:8080``) and requires an
API key supplied through the environment.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

import requests

from ..config import Settings

MAX_ALERTS = 500


class ZapError(RuntimeError):
    """ZAP responded with an error or did not finish in time."""


class ZapUnavailableError(ZapError):
    """ZAP could not be reached at all."""


class ScanCancelled(RuntimeError):
    """Raised when the operator cancels a running scan."""


@dataclass
class ZapScanResult:
    base_url: str
    alerts: list[dict] = field(default_factory=list)
    spider_urls: int = 0
    warnings: list[str] = field(default_factory=list)
    version: str | None = None

    @property
    def alert_count(self) -> int:
        return len(self.alerts)


class ZapClient:
    def __init__(self, settings: Settings, http: requests.Session | None = None) -> None:
        self.settings = settings
        self.base_url = settings.zap_base_url
        self.api_key = settings.zap_api_key
        self._session = http or requests.Session()
        self._session.headers.update({"Accept": "application/json"})

    # -- low level -----------------------------------------------------
    def _request(self, component: str, action_or_view: str, params: dict | None = None) -> dict:
        if not self.api_key:
            raise ZapUnavailableError(
                "ZAP_API_KEY is not configured, so the ZAP integration is disabled."
            )
        url = f"{self.base_url}/JSON/{component}/{action_or_view}/"
        query = dict(params or {})
        query["apikey"] = self.api_key
        try:
            response = self._session.get(url, params=query, timeout=self.settings.zap_timeout_seconds)
        except requests.RequestException as exc:
            raise ZapUnavailableError(
                f"ZAP is not reachable at {self.base_url} ({type(exc).__name__}). "
                "Start the zap service and check ZAP_BASE_URL/ZAP_API_KEY."
            ) from exc

        if response.status_code != 200:
            raise ZapError(f"ZAP returned HTTP {response.status_code} for {component}/{action_or_view}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ZapError(f"ZAP returned non-JSON output for {component}/{action_or_view}") from exc

        if isinstance(payload, dict) and "code" in payload and "message" in payload:
            raise ZapError(f"ZAP API error: {payload.get('message')}")
        return payload

    # -- health --------------------------------------------------------
    def version(self) -> str:
        payload = self._request("core", "view/version")
        return str(payload.get("version", "unknown"))

    def health(self) -> tuple[bool, str]:
        try:
            version = self.version()
            return True, f"ZAP {version} reachable"
        except ZapError as exc:
            return False, str(exc)

    # -- scan flow -----------------------------------------------------
    def run_passive_scan(
        self,
        base_url: str,
        cancel_check: Callable[[], bool] | None = None,
        progress: Callable[[int, str], None] | None = None,
        extra_deadline: float | None = None,
    ) -> ZapScanResult:
        """Crawl and passively scan one approved base URL."""
        settings = self.settings
        result = ZapScanResult(base_url=base_url)
        result.version = self.version()
        cancelled = cancel_check or (lambda: False)
        report = progress or (lambda _pct, _stage: None)

        # Isolate alerts per scan so previous runs do not leak into this report.
        try:
            self._request("core", "action/newSession", {"name": "scanner", "overwrite": "true"})
        except ZapError as exc:  # session isolation is best-effort
            result.warnings.append(f"Could not start a fresh ZAP session: {exc}")

        if extra_deadline is not None and time.monotonic() >= extra_deadline:
            result.warnings.append(
                "The scan time budget was exhausted before the ZAP crawl could start; "
                "only deterministic Python checks are included."
            )
            return result

        report(30, "Starting ZAP spider")
        spider_payload = self._request(
            "spider",
            "action/scan",
            {
                "url": base_url,
                "maxChildren": str(settings.zap_spider_max_children),
                "recurse": "true",
                "subtreeOnly": "true",
            },
        )
        scan_id = str(spider_payload.get("scan", "0"))

        deadline = time.monotonic() + settings.zap_passive_wait_seconds
        if extra_deadline is not None:
            deadline = min(deadline, extra_deadline)
        spider_complete = False
        while time.monotonic() < deadline:
            if cancelled():
                self._safe_stop_spider(scan_id)
                raise ScanCancelled("Scan cancelled by operator")
            try:
                status = int(self._request("spider", "view/status", {"scanId": scan_id}).get("status", 0))
            except (ZapError, TypeError, ValueError) as exc:
                result.warnings.append(f"Could not read spider status: {exc}")
                break
            report(30 + int(status * 0.3), f"ZAP spider crawl {status}%")
            if status >= 100:
                spider_complete = True
                break
            time.sleep(1.5)

        if not spider_complete:
            result.warnings.append(
                "ZAP spider did not reach 100% within the configured time; results may be partial."
            )
            self._safe_stop_spider(scan_id)

        result.spider_urls = self._count_spider_urls()
        if cancelled():
            raise ScanCancelled("Scan cancelled by operator")

        report(65, "Waiting for ZAP passive scan")
        passive_complete = self._wait_for_passive(deadline, cancelled, result)
        if not passive_complete:
            result.warnings.append(
                "ZAP passive scan did not finish within the configured time; alerts collected so far are included."
            )

        if cancelled():
            raise ScanCancelled("Scan cancelled by operator")

        report(80, "Collecting ZAP alerts")
        result.alerts = self._fetch_alerts(base_url)
        result.warnings.append(
            "ZAP only reports alerts triggered by crawled traffic; absence of an alert is not proof "
            "that a vulnerability is absent."
        )
        return result

    def _safe_stop_spider(self, scan_id: str) -> None:
        try:
            self._request("spider", "action/stop", {"scanId": scan_id})
        except ZapError:
            pass

    def _wait_for_passive(
        self, deadline: float, cancelled: Callable[[], bool], result: ZapScanResult
    ) -> bool:
        while time.monotonic() < deadline:
            if cancelled():
                raise ScanCancelled("Scan cancelled by operator")
            try:
                records = int(self._request("pscan", "view/recordsToScan").get("recordsToScan", 0))
            except (ZapError, TypeError, ValueError) as exc:
                result.warnings.append(f"Could not read passive scan queue: {exc}")
                return False
            if records <= 0:
                return True
            time.sleep(1.5)
        return False

    def _count_spider_urls(self) -> int:
        """Number of URLs discovered by the spider (0 when the API shape differs).

        ZAP's spider result endpoints changed across versions; the count is
        informational only, so failures are tolerated.
        """
        try:
            payload = self._request("spider", "view/results", {"start": "0", "count": "500"})
            return len(payload.get("results") or [])
        except (ZapError, TypeError, ValueError):
            return 0

    def _fetch_alerts(self, base_url: str) -> list[dict]:
        alerts: list[dict] = []
        start = 0
        page = 100
        while len(alerts) < MAX_ALERTS:
            payload = self._request(
                "core",
                "view/alerts",
                {"baseurl": base_url, "start": str(start), "count": str(page)},
            )
            batch = payload.get("alerts") or []
            if not batch:
                break
            alerts.extend(batch)
            if len(batch) < page:
                break
            start += page
        return alerts[:MAX_ALERTS]

    def stop_all_scans(self) -> None:
        """Best-effort stop used when a scan is cancelled."""
        try:
            self._request("spider", "action/stopAll")
        except ZapError:
            pass
