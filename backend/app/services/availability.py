"""Availability probes for optional services (ZAP, Ollama)."""

from __future__ import annotations

import requests

from ..config import Settings
from ..schemas.system import ServiceStatus


def check_zap(settings: Settings) -> ServiceStatus:
    if not settings.zap_api_key:
        return ServiceStatus(
            available=False,
            detail="ZAP_API_KEY is not configured, so ZAP integration is disabled.",
            url=settings.zap_base_url,
        )
    try:
        response = requests.get(
            f"{settings.zap_base_url}/JSON/core/view/version/",
            params={"apikey": settings.zap_api_key},
            timeout=1.5,
        )
    except requests.RequestException as exc:
        return ServiceStatus(
            available=False,
            detail=f"ZAP is not reachable ({type(exc).__name__}).",
            url=settings.zap_base_url,
        )
    if response.status_code != 200:
        return ServiceStatus(
            available=False,
            detail=f"ZAP returned HTTP {response.status_code}.",
            url=settings.zap_base_url,
        )
    try:
        version = response.json().get("version", "unknown")
    except ValueError:
        version = "unknown"
    return ServiceStatus(available=True, detail=f"ZAP {version} reachable", url=settings.zap_base_url)


def check_ai(analysis_service, settings: Settings) -> ServiceStatus:
    status = analysis_service.availability()
    return ServiceStatus(
        available=bool(status.available and status.model_present),
        detail=status.detail,
        url=settings.ollama_base_url,
        model=settings.ollama_model,
    )
