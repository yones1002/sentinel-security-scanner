"""Offline HTML rendering for one scan report.

The renderer reads the packaged template and returns a string. It does not
scan, write into the target, or open a network connection. Jinja2 is imported
only when a report is rendered.
"""

from __future__ import annotations

from sentinel.errors import UsageError
from sentinel.models import Comparison, ScanReport


class HtmlReportRenderer:
    """Deterministic HTML document for a ``ScanReport``."""

    format_id = "html"

    def render(self, report: ScanReport, compare: Comparison | None = None) -> str:
        document = _selected_report(report, compare)
        environment = _environment()
        template = environment.get_template("report.html.j2")
        rendered = template.render(report=document)
        if rendered.endswith("\n"):
            return rendered
        return rendered + "\n"


def _environment():
    try:
        from jinja2 import Environment, PackageLoader, select_autoescape
    except ImportError as exc:
        raise UsageError("install sentinel[html]") from exc
    return Environment(
        loader=PackageLoader("sentinel.reports", "templates"),
        autoescape=select_autoescape(enabled_extensions=("html", "htm", "xml", "j2")),
    )


def _selected_report(report: ScanReport, compare: Comparison | None) -> ScanReport:
    if not isinstance(report, ScanReport):
        raise TypeError("report must be a ScanReport")
    if compare is None:
        return report
    if not isinstance(compare, Comparison):
        raise TypeError("compare must be a Comparison or None")
    if report.comparison is None:
        return report.model_copy(update={"comparison": compare})
    if report.comparison != compare:
        raise ValueError("comparison argument does not match report.comparison")
    return report
