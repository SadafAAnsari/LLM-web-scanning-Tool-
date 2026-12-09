"""Tests for configuration loading and derived paths.

A wrong derived path silently writes data next to the source tree or points the
scanner at the wrong target list, so these are worth pinning.
"""

from __future__ import annotations

import json

import pytest
from app.config import PROJECT_ROOT, Settings
from pydantic import ValidationError


def _settings(**overrides) -> Settings:
    # _env_file=None keeps the developer's local .env out of the test.
    return Settings(_env_file=None, **overrides)


def test_base_urls_lose_their_trailing_slash() -> None:
    settings = _settings(
        zap_base_url="http://zap:8080/",
        ollama_base_url="http://127.0.0.1:11434///",
    )
    assert settings.zap_base_url == "http://zap:8080"
    assert settings.ollama_base_url == "http://127.0.0.1:11434"


def test_the_scan_budget_defaults_to_fifty_five_seconds() -> None:
    assert _settings().scan_max_duration_seconds == 55


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("request_timeout_seconds", 0),
        ("max_response_bytes", 0),
        ("scan_max_duration_seconds", 0),
        ("scan_max_requests", -5),
        ("scan_crawl_depth", 0),
        ("scan_max_concurrency", 0),
        ("monitoring_poll_seconds", 0),
        ("ai_temperature", 3.0),
        ("ai_max_retrieved_docs", -1),
    ],
)
def test_invalid_numeric_limits_are_rejected(field: str, value: float) -> None:
    with pytest.raises(ValidationError):
        _settings(**{field: value})


def test_zero_ai_retries_is_allowed() -> None:
    assert _settings(ollama_max_retries=0).ollama_max_retries == 0


def test_private_targets_are_disabled_by_default() -> None:
    assert _settings().allow_private_targets is False


def test_a_relative_data_dir_resolves_against_the_project_root(tmp_path) -> None:
    settings = _settings(data_dir="data/test-relative")
    assert settings.resolved_data_dir == PROJECT_ROOT / "data" / "test-relative"


def test_an_absolute_data_dir_is_kept(tmp_path) -> None:
    settings = _settings(data_dir=str(tmp_path / "custom-data"))
    assert settings.resolved_data_dir == tmp_path / "custom-data"


def test_resolved_directories_are_created(tmp_path) -> None:
    settings = _settings(
        data_dir=str(tmp_path / "d"),
        reports_dir=str(tmp_path / "r"),
    )
    assert settings.resolved_data_dir.is_dir()
    assert settings.resolved_reports_dir.is_dir()


def test_the_database_url_defaults_to_sqlite_in_the_data_dir(tmp_path) -> None:
    settings = _settings(data_dir=str(tmp_path / "d"))
    assert settings.sqlalchemy_url == f"sqlite:///{(tmp_path / 'd' / 'scanner.db').as_posix()}"


def test_an_explicit_database_url_wins(tmp_path) -> None:
    settings = _settings(database_url="postgresql+psycopg://user@host/db")
    assert settings.sqlalchemy_url == "postgresql+psycopg://user@host/db"


def test_cors_origins_are_split_and_trimmed() -> None:
    settings = _settings(cors_origins=" http://a.test , ,http://b.test ")
    assert settings.allowed_origins == ["http://a.test", "http://b.test"]


def test_the_approved_target_list_ships_with_the_project() -> None:
    targets = _settings().load_approved_targets()
    assert isinstance(targets, list) and targets
    # Every entry is selectable by id and carries the URLs the UI may show.
    assert all("id" in target for target in targets)
    assert all("display_url" in target for target in targets)


def test_a_missing_target_list_raises(tmp_path) -> None:
    settings = _settings(approved_targets_file=str(tmp_path / "missing.json"))
    with pytest.raises(FileNotFoundError):
        settings.load_approved_targets()


def test_an_empty_target_list_raises(tmp_path) -> None:
    path = tmp_path / "targets.json"
    path.write_text(json.dumps({"targets": []}), encoding="utf-8")
    settings = _settings(approved_targets_file=str(path))
    with pytest.raises(ValueError):
        settings.load_approved_targets()


def test_a_malformed_target_list_raises(tmp_path) -> None:
    path = tmp_path / "targets.json"
    path.write_text(json.dumps({"targets": "not-a-list"}), encoding="utf-8")
    settings = _settings(approved_targets_file=str(path))
    with pytest.raises(ValueError):
        settings.load_approved_targets()


def test_the_knowledge_base_defaults_inside_the_project() -> None:
    assert _settings().knowledge_base_path == PROJECT_ROOT / "knowledge_base" / "security_guidance.json"
