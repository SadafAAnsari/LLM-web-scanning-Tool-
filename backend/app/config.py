"""Application configuration.

All runtime configuration is read from environment variables (and the optional
``.env`` file). Secrets are never stored in source code; see ``.env.example``.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    """Typed application settings.

    Field names map to upper-case environment variables, e.g. ``ollama_model``
    is configured with ``OLLAMA_MODEL``.
    """

    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / ".env", BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- General ---------------------------------------------------------
    app_name: str = "SENTINELAI"
    app_full_name: str = "Universal LLM-Assisted Automated Web Application Security Scanner"
    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    api_prefix: str = "/api"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Storage ---------------------------------------------------------
    database_url: str = ""
    data_dir: str = ""
    reports_dir: str = ""

    # --- Lab / scope -----------------------------------------------------
    lab_network_mode: Literal["docker", "native"] = "native"
    approved_targets_file: str = ""
    knowledge_base_file: str = ""
    allow_custom_targets: bool = True
    allow_private_targets: bool = False
    request_timeout_seconds: float = Field(default=10.0, gt=0)
    max_response_bytes: int = Field(default=512_000, gt=0)
    scan_max_duration_seconds: int = Field(default=55, gt=0)
    scan_max_requests: int = Field(default=150, gt=0)
    scan_crawl_depth: int = Field(default=2, ge=1)
    scan_max_concurrency: int = Field(default=2, ge=1)

    # --- Reconnaissance ---------------------------------------------------
    recon_enabled: bool = True
    recon_max_pages: int = 6
    recon_max_resources: int = 300

    # --- Deep discovery profile ------------------------------------------
    # The deep profile keeps the same wall-clock budget but spends it on a
    # wider crawl, JavaScript bundle analysis and a short curated path list.
    # None of it sends attack payloads: every request is a plain GET inside
    # the authorised scope.
    deep_recon_max_pages: int = 25
    deep_recon_max_resources: int = 800
    deep_scan_max_requests: int = 300
    deep_max_concurrency: int = 4
    deep_js_assets: int = 10
    deep_discovery_paths: int = 14
    deep_discovery_enabled: bool = True

    # --- Continuous monitoring -------------------------------------------
    monitoring_enabled: bool = True
    monitoring_poll_seconds: int = Field(default=60, gt=0)
    monitoring_max_schedules: int = Field(default=50, ge=1)

    # --- ZAP -------------------------------------------------------------
    zap_base_url: str = "http://zap:8080"
    zap_api_key: str = ""
    zap_timeout_seconds: float = 30.0
    zap_spider_max_children: int = 5
    zap_passive_wait_seconds: int = 40

    # --- AI --------------------------------------------------------------
    ai_enabled: bool = True
    ai_triage_async: bool = True
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:1.5b-instruct"
    ollama_timeout_seconds: float = Field(default=120.0, gt=0)
    ollama_max_retries: int = Field(default=2, ge=0)
    ai_max_input_chars: int = Field(default=6000, gt=0)
    ai_max_retrieved_docs: int = Field(default=3, ge=0)
    ai_max_findings_per_scan: int = Field(default=6, ge=0)
    ai_temperature: float = Field(default=0.1, ge=0.0, le=2.0)

    # --- Reports ---------------------------------------------------------
    report_author: str = "Cybersecurity Student Project"
    report_organisation: str = "University Cybersecurity Lab"

    @field_validator("ollama_base_url", "zap_base_url")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    # ------------------------------------------------------------------
    # Derived paths. Using properties keeps a single source of truth and
    # guarantees directories exist before anything tries to write to them.
    # ------------------------------------------------------------------
    @staticmethod
    def _resolve_path(value: str, default: Path) -> Path:
        """Resolve a configuration path against the project root.

        Relative values in `.env` (for example `knowledge_base/security_guidance.json`)
        must not depend on the process working directory: the backend is normally
        started from `backend/`, while the file lives at the repository root.
        """
        if not value:
            return default
        path = Path(value)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path

    @property
    def resolved_data_dir(self) -> Path:
        path = self._resolve_path(self.data_dir, PROJECT_ROOT / "data")
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def resolved_reports_dir(self) -> Path:
        path = self._resolve_path(self.reports_dir, PROJECT_ROOT / "reports")
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def sqlalchemy_url(self) -> str:
        if self.database_url:
            return self.database_url
        db_path = (self.resolved_data_dir / "scanner.db").as_posix()
        return f"sqlite:///{db_path}"

    @property
    def allowed_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def approved_targets_path(self) -> Path:
        return self._resolve_path(
            self.approved_targets_file, PROJECT_ROOT / "config" / "approved_targets.json"
        )

    @property
    def knowledge_base_path(self) -> Path:
        return self._resolve_path(
            self.knowledge_base_file, PROJECT_ROOT / "knowledge_base" / "security_guidance.json"
        )

    def load_approved_targets(self) -> list[dict]:
        path = self.approved_targets_path
        if not path.exists():
            raise FileNotFoundError(f"Approved target list not found: {path}")
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        targets = data.get("targets", [])
        if not isinstance(targets, list) or not targets:
            raise ValueError("Approved target list is empty or malformed")
        return targets


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
