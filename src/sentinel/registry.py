"""Explicit scanner registration.

Registration does not read entry points. Surface, Semgrep, OSV-Scanner, Trivy,
Bandit, passive HTTP, JSON, Markdown, and HTML are registered here. ``builtin_scanners`` applies the timeout
ceiling. The engine does not clamp a timeout that reaches ``run_scan`` directly.
"""

from __future__ import annotations

from collections.abc import Sequence

from sentinel.errors import UsageError
from sentinel.protocols import ReportRenderer, Scanner
from sentinel.reports.json_report import JsonReportRenderer
from sentinel.reports.markdown_report import MarkdownReportRenderer
from sentinel.scanners.bandit import BanditScanner
from sentinel.scanners.osv import OsvScanner
from sentinel.scanners.passive_http import PassiveHttpScanner
from sentinel.scanners.semgrep import SemgrepScanner
from sentinel.scanners.surface import SurfaceScanner
from sentinel.scanners.trivy import TrivyScanner

_STATIC_TIMEOUT_S = 600
_DYNAMIC_TIMEOUT_S = 180


def builtin_scanners() -> tuple[Scanner, ...]:
    """Return the built-in scanners in stable registration order."""
    selected: tuple[Scanner, ...] = (
        SurfaceScanner(),
        SemgrepScanner(),
        OsvScanner(),
        TrivyScanner(),
        BanditScanner(),
        PassiveHttpScanner(),
    )
    enforce_registration(selected)
    return selected


def renderers() -> tuple[ReportRenderer, ...]:
    """Return JSON, Markdown, and HTML without importing Jinja2."""
    from sentinel.reports.html_report import HtmlReportRenderer

    selected: tuple[ReportRenderer, ...] = (
        JsonReportRenderer(),
        MarkdownReportRenderer(),
        HtmlReportRenderer(),
    )
    enforce_renderer_ids(selected)
    return selected


def enforce_registration(scanners: Sequence[Scanner]) -> None:
    """Reject duplicate names and timeouts above the mode ceiling.

    A scanner whose modes include ``dynamic`` uses the 180 second ceiling,
    including when it also lists ``static``. A static-only scanner uses 600.
    """
    names: list[str] = []
    for scanner in scanners:
        if scanner.name in names:
            raise UsageError(f"duplicate scanner name {scanner.name}")
        names.append(scanner.name)
    for scanner in scanners:
        _reject_timeout(scanner)


def enforce_renderer_ids(renderers_to_check: Sequence[ReportRenderer]) -> None:
    """Reject two renderers that share a format id."""
    names = [item.format_id for item in renderers_to_check]
    if len(names) != len(set(names)):
        raise UsageError("duplicate renderer format_id")


def _reject_timeout(scanner: Scanner) -> None:
    dynamic = "dynamic" in scanner.modes
    ceiling = _DYNAMIC_TIMEOUT_S if dynamic else _STATIC_TIMEOUT_S
    if scanner.timeout_s > ceiling:
        kind = "dynamic" if dynamic else "static"
        raise UsageError(
            f"{kind} scanner {scanner.name} timeout_s {scanner.timeout_s} exceeds {ceiling}"
        )
