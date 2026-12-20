"""Offline HTML report rendering. The renderer does not scan or write a target."""

from __future__ import annotations

import os
import subprocess
import sys
import tomllib
import uuid
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path

import pytest

from sentinel.config import load_scan_config
from sentinel.engine import run_scan
from sentinel.errors import UsageError
from sentinel.models import (
    ChangedFinding,
    Comparison,
    ComponentKind,
    Evidence,
    ExecutedScanner,
    Finding,
    FindingKind,
    Framework,
    Language,
    Location,
    Recommendation,
    ReportComponent,
    ScannerSection,
    ScanReport,
    Severity,
    SkippedScanner,
)
from sentinel.protocols import ReportRenderer, ScanContext, ScanMode
from sentinel.reports.html_report import HtmlReportRenderer
from sentinel.sandbox.unavailable import UnavailableDynamicRuntime
from sentinel.scanners.surface import SurfaceScanner

_ROOT = Path(__file__).resolve().parents[1]
_TITLE = "<script>alert(1)</script>"
_PATH = '"><img src=x onerror=alert(1)>'
_SUMMARY = "<script>evidence</script>"
_SNIPPET = "<script>snippet</script>"
_LIMITATION = "<script>limitation</script>"
_REMEDIATION = "<script>remediation</script>"
_WITHHELD_PATH = "/not-a-finding"
_HOST_MARKER = "HOST-MARKER-SHOULD-NOT-APPEAR"
_EXAMPLE_FIXTURE = _ROOT / "tests" / "fixtures" / "monorepo_tiny"
_EXAMPLE_PATH = _ROOT / "docs" / "examples" / "monorepo-report.html"
_EXAMPLE_TIME = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
_EXAMPLE_SCAN_ID = "00000000-0000-4000-8000-000000000001"


def _recommendation() -> Recommendation:
    return Recommendation(
        what_is_wrong=_REMEDIATION,
        why_dangerous="These files often hold credentials.",
        where="apps/api/.env",
        recommended_fix="Keep real environment files out of the tree.",
        how_to_verify="Re-run the scan and confirm the rule is absent.",
    )


def _finding() -> Finding:
    return Finding(
        id=str(uuid.uuid4()),
        fingerprint="ab" * 32,
        title=_TITLE,
        severity=Severity.HIGH,
        confidence="high",
        kind=FindingKind.MISCONFIGURATION,
        location=Location(path=_PATH),
        explanation="A file named .env was found. Contents were not read.",
        evidence=Evidence(
            scanner="surface",
            scanner_version="0.0.1",
            rule_pack_version="surface-1",
            summary=_SUMMARY,
            snippet=_SNIPPET,
            rule_id="sentinel.surface.env-file",
        ),
        remediation=_recommendation(),
        references=["https://owasp.org/www-project-secrets-management/"],
        scanner="surface",
        scanner_version="0.0.1",
        false_positive_notes="A fixture file is still a match.",
        component_id="apps/api",
    )


def _report(**overrides: object) -> ScanReport:
    now = datetime(2026, 11, 2, 12, 0, tzinfo=UTC)
    payload: dict[str, object] = {
        "sentinel_version": "0.0.1",
        "scan_id": "00000000-0000-4000-8000-000000000001",
        "target": "scans/api",
        "mode": "static",
        "started_at": now,
        "finished_at": now,
        "duration_ms": 5,
        "components": [
            ReportComponent(
                component_id="apps/api",
                languages=[Language.PHP],
                frameworks=[Framework.LARAVEL],
                evidence=["apps/api/artisan"],
                kind=ComponentKind.APPLICATION,
            )
        ],
        "scanners": ScannerSection(
            executed=[
                ExecutedScanner(
                    name="surface",
                    version="0.0.1",
                    rule_pack_version="surface-1",
                    tool_version=None,
                    duration_ms=4,
                    status="executed",
                    finding_count=1,
                )
            ],
            skipped=[
                SkippedScanner(name="semgrep", reason="no local semgrep config", failed=False)
            ],
        ),
        "dynamic_requests": {
            "sent": [{"method": "GET", "path": "/health"}],
            "withheld": [{"class": "ambiguous", "method": "GET", "path": _WITHHELD_PATH}],
        },
        "totals": {"high": 1},
        "limitations": [_LIMITATION],
        "findings": [_finding()],
    }
    payload.update(overrides)
    return ScanReport.model_validate(payload)


def _comparison(scan_id: str, fingerprint: str = "cd" * 32) -> Comparison:
    return Comparison(
        baseline_scan_id=scan_id,
        new=[fingerprint],
        resolved=[],
        persisting=[],
        changed=[],
        resolved_findings=[],
    )


def _render(report: ScanReport | object, compare: object = None) -> str:
    return HtmlReportRenderer().render(report, compare)  # type: ignore[arg-type]


def _example_html(work_dir: Path) -> str:
    """Render a real fixture scan with only non-diagnostic metadata stabilized."""
    loaded = load_scan_config(None, target=_EXAMPLE_FIXTURE, attested=True)
    context = ScanContext(
        scan_id=_EXAMPLE_SCAN_ID,
        mode=ScanMode.STATIC,
        target=_EXAMPLE_FIXTURE,
        url=None,
        url_host=None,
        pinned_address=None,
        started_at=_EXAMPLE_TIME,
        components=(),
        config=loaded.config,
        authorization=loaded.authorization,
        work_dir=work_dir,
    )
    scanned = run_scan(
        context,
        (SurfaceScanner(),),
        dynamic=UnavailableDynamicRuntime(),
        store=None,
    )
    assert [finding.location.path for finding in scanned.findings] == ["apps/api/.env"]
    assert scanned.findings[0].evidence.rule_id == "sentinel.surface.env-file"
    assert scanned.findings[0].evidence.snippet is None
    stable_findings = [
        finding.model_copy(update={"id": str(uuid.UUID(int=index + 1, version=4))})
        for index, finding in enumerate(scanned.findings)
    ]
    stable_scanners = scanned.scanners.model_copy(
        update={
            "executed": [
                item.model_copy(update={"duration_ms": 0})
                for item in scanned.scanners.executed
            ]
        }
    )
    stable = scanned.model_copy(
        update={
            "target": "tests/fixtures/monorepo_tiny",
            "finished_at": _EXAMPLE_TIME,
            "duration_ms": 0,
            "scanners": stable_scanners,
            "findings": stable_findings,
        }
    )
    rendered = HtmlReportRenderer().render(stable)
    return "\n".join(line.rstrip() for line in rendered.splitlines()) + "\n"


def test_checked_in_example_matches_real_monorepo_scan(tmp_path: Path) -> None:
    rendered = _example_html(tmp_path)
    assert _example_html(tmp_path) == rendered
    assert rendered == _EXAMPLE_PATH.read_text(encoding="utf-8")
    assert "apps/api/.env" in rendered
    assert "CANARY_SHOULD_NOT_APPEAR_IN_REPORT" not in rendered
    assert str(_ROOT) not in rendered


def _section(document: str, section_id: str, following: str | None) -> str:
    start = document.split(f'id="{section_id}"', 1)[1]
    if following is None:
        return start
    return start.split(f'id="{following}"', 1)[0]


def test_html_renderer_uses_the_packaged_template(monkeypatch: pytest.MonkeyPatch) -> None:
    from jinja2 import Environment

    seen: list[str] = []
    original = Environment.get_template

    def wrapped(self: Environment, name: str, *args: object, **kwargs: object):
        seen.append(name)
        return original(self, name, *args, **kwargs)

    monkeypatch.setattr(Environment, "get_template", wrapped)
    report = _report()
    rendered = _render(report)
    assert seen == ["report.html.j2"]
    assert isinstance(rendered, str)
    assert rendered.startswith("<!DOCTYPE html>\n")
    assert rendered.rstrip().endswith("</html>")
    HTMLParser().feed(rendered)
    assert HtmlReportRenderer().format_id == "html"
    assert isinstance(HtmlReportRenderer(), ReportRenderer)


def test_scan_line_precedes_text_severity_totals() -> None:
    report = _report()
    rendered = _render(report)
    scan_line = f"Scan: {report.scan_id}"
    assert scan_line in rendered
    assert rendered.index(scan_line) < rendered.index("<h2>Totals</h2>")
    assert "<td>high</td>" in rendered
    assert ">critical<" in rendered
    assert ">informational<" in rendered
    assert "apps/api" in rendered
    assert "surface" in rendered
    assert "no local semgrep config" in rendered
    assert _LIMITATION not in rendered
    assert "&lt;script&gt;limitation&lt;/script&gt;" in rendered


def test_untrusted_report_text_is_escaped_by_the_template() -> None:
    rendered = _render(_report())
    findings = _section(rendered, "findings", None)
    assert _TITLE not in rendered
    assert "<script" not in rendered.lower()
    assert "&amp;lt;script" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in findings
    assert "&lt;script&gt;evidence&lt;/script&gt;" in findings
    assert "&lt;script&gt;snippet&lt;/script&gt;" in findings
    assert "&lt;script&gt;remediation&lt;/script&gt;" in findings
    assert _PATH not in rendered
    assert "<img" not in rendered.lower()
    # MarkupSafe writes a quote in text as &#34;, not &quot;.
    assert "&#34;&gt;&lt;img src=x onerror=alert(1)&gt;" in findings
    withheld = _section(rendered, "withheld", "findings")
    assert "Withheld requests are not findings." in withheld
    assert _WITHHELD_PATH in withheld
    assert _WITHHELD_PATH not in findings
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" not in withheld


def test_template_and_renderer_do_not_mark_report_data_safe() -> None:
    source = (_ROOT / "src" / "sentinel" / "reports" / "html_report.py").read_text(encoding="utf-8")
    template = (
        _ROOT / "src" / "sentinel" / "reports" / "templates" / "report.html.j2"
    ).read_text(encoding="utf-8")
    rendered = _render(_report())
    for blob in (source, template):
        assert "|safe" not in blob
        assert "autoescape false" not in blob
        assert "Markup(" not in blob
    assert 'enabled_extensions=("html", "htm", "xml", "j2")' in source
    lowered = rendered.lower()
    assert "<link" not in lowered
    assert "<img" not in lowered
    assert "@import" not in lowered
    assert "url(" not in lowered
    assert "cdn" not in lowered
    assert 'href="http' not in lowered
    assert "src=\"http" not in lowered


def test_renderer_does_not_read_or_write_the_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    secret = target / "secret.txt"
    secret.write_text("CANARY-TARGET-BYTES\n", encoding="utf-8")
    before = sorted(path.name for path in target.iterdir())
    monkeypatch.setenv("SENTINEL_HOST_MARKER", _HOST_MARKER)
    real_open = open

    def guarded(file: object, *args: object, **kwargs: object):
        raw = file if isinstance(file, str | Path) else getattr(file, "name", "")
        if str(target) in str(raw):
            raise AssertionError(f"renderer opened {raw}")
        return real_open(file, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("builtins.open", guarded)
    rendered = _render(_report(target=str(target)))
    assert secret.read_text(encoding="utf-8") == "CANARY-TARGET-BYTES\n"
    assert sorted(path.name for path in target.iterdir()) == before
    assert "CANARY-TARGET-BYTES" not in rendered
    assert _HOST_MARKER not in rendered
    assert os.getcwd() not in rendered


def test_invalid_compare_is_rejected_like_the_other_renderers() -> None:
    report = _report()
    stored = _comparison("00000000-0000-4000-8000-000000000099")
    other = _comparison("00000000-0000-4000-8000-000000000098", "ef" * 32)
    rendered = _render(report, stored)
    assert stored.baseline_scan_id in rendered
    assert f"Scan: {report.scan_id}" in rendered
    with pytest.raises(ValueError, match="comparison argument does not match report.comparison"):
        _render(_report(comparison=stored), other)
    with pytest.raises(TypeError, match="report must be a ScanReport"):
        _render(object(), None)
    with pytest.raises(TypeError, match="compare must be a Comparison or None"):
        _render(report, object())


def test_comparison_shows_deltas_and_escapes_resolved_finding_text() -> None:
    resolved = _finding()
    baseline = "00000000-0000-4000-8000-000000000099"
    shared_fp = "de" * 32
    new_fp = "cd" * 32
    comparison = Comparison(
        baseline_scan_id=baseline,
        new=[new_fp],
        resolved=[resolved.fingerprint],
        persisting=[shared_fp],
        changed=[ChangedFinding(
            fingerprint=shared_fp, baseline_severity="low", severity="high",
            baseline_kind="potential", kind="misconfiguration",
        )],
        resolved_findings=[resolved],
    )
    report = _report(findings=[], comparison=comparison)
    rendered = _render(report)
    assert '<section id="comparison">' in rendered
    delta = _section(rendered, "comparison", None)
    for text in (baseline, new_fp, shared_fp, resolved.fingerprint, "New (1)", "Resolved (1)",
                 "Persisting (1)", "Changed (1)", "potential", "misconfiguration", "low", "high"):
        assert text in delta
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in delta
    assert "&lt;img" in delta
    assert "<script>" not in delta
    assert "<img" not in delta


def test_comparison_section_is_only_present_when_requested() -> None:
    assert '<section id="comparison">' not in _render(_report())
    empty = _comparison(_EXAMPLE_SCAN_ID).model_copy(update={"new": []})
    delta = _section(_render(_report(comparison=empty)), "comparison", None)
    for label in ("New", "Resolved", "Persisting", "Changed"):
        assert f"{label} (0)" in delta


def test_missing_jinja_names_the_html_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = __import__

    def blocked(name: str, *args: object, **kwargs: object):
        if name == "jinja2" or name.startswith("jinja2."):
            raise ImportError("jinja2 is not installed")
        return real_import(name, *args, **kwargs)

    for module_name in list(sys.modules):
        if module_name == "jinja2" or module_name.startswith("jinja2."):
            monkeypatch.delitem(sys.modules, module_name)
    monkeypatch.setattr("builtins.__import__", blocked)
    with pytest.raises(UsageError, match=r"install sentinel\[html\]"):
        _render(_report())


def test_cli_import_does_not_load_jinja() -> None:
    probe = (
        "import sys\n"
        "import sentinel.cli\n"
        "assert 'jinja2' not in sys.modules\n"
        "assert 'sentinel.reports.html_report' not in sys.modules\n"
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr


def test_html_extra_is_optional_and_the_template_is_package_data() -> None:
    document = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = document["project"]
    assert all("jinja" not in item for item in project["dependencies"])
    optional = project["optional-dependencies"]
    assert "jinja2>=3.1" in optional["html"]
    assert "jinja2>=3.1" in optional["dev"]
    package_data = document["tool"]["setuptools"]["package-data"]["sentinel.reports"]
    assert "templates/*.j2" in package_data
    from importlib.resources import files

    template = files("sentinel.reports").joinpath("templates/report.html.j2").read_text(
        encoding="utf-8"
    )
    assert "Scan: {{ report.scan_id }}" in template
    assert "<h2>Totals</h2>" in template
