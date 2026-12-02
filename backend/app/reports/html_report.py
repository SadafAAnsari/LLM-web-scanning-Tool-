from __future__ import annotations

import logging
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..config import Settings

logger = logging.getLogger(__name__)

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(enabled_extensions=("html", "j2", "html.j2"), default=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_html_report(context: dict) -> str:
    template = _env.get_template("report.html.j2")
    return template.render(**context)


def report_paths(settings: Settings, scan_id: str) -> tuple[Path, Path]:
    directory = settings.resolved_reports_dir
    return (
        directory / f"scan-{scan_id[:12]}-report.html",
        directory / f"scan-{scan_id[:12]}-report.pdf",
    )


def write_html_report(context: dict, settings: Settings, scan_id: str) -> tuple[str, Path]:
    """Render the report and persist a copy.

    A failure to write the archive copy (for example a read-only volume) must
    not break the download: the rendered HTML is still returned to the caller.
    """
    html = render_html_report(context)
    html_path, _ = report_paths(settings, scan_id)
    try:
        html_path.write_text(html, encoding="utf-8")
    except OSError as exc:  # pragma: no cover - depends on the host filesystem
        logger.warning("Could not archive HTML report at %s: %s", html_path, exc)
    return html, html_path
