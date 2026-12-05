"""Fingerprint comparison and its report-level limitations."""

from __future__ import annotations

import uuid

import pytest
from pydantic import ValidationError

from sentinel.history.compare import BUCKET_LIMITATION, compare_reports, comparison_limitations
from sentinel.models import Finding, FindingKind, ScanReport, Severity
from sentinel.reports.json_report import JsonReportRenderer
from sentinel.reports.markdown_report import MarkdownReportRenderer
from test_history import _finding, _report


def _row(hex_pair: str, **updates: object) -> Finding:
    return _finding(fingerprint=hex_pair * 32).model_copy(update=updates)


def test_new_resolved_persisting_changed_and_deterministic_order() -> None:
    resolved_b = _row("bb")
    resolved_a = _row("aa")
    shared = _row("cc")
    changed = _row("dd", severity=Severity.LOW, kind=FindingKind.POTENTIAL)
    baseline = _report(changed, resolved_b, shared, resolved_a)
    current = _report(
        _row("ee"),
        changed.model_copy(update={"severity": Severity.HIGH, "kind": FindingKind.CONFIRMED}),
        shared.model_copy(
            update={
                "id": str(uuid.uuid4()),
                "evidence": shared.evidence.model_copy(update={"summary": "different evidence"}),
            }
        ),
    )
    result = compare_reports(baseline, current)
    assert result.new == ["ee" * 32]
    assert result.resolved == ["aa" * 32, "bb" * 32]
    assert result.persisting == ["cc" * 32, "dd" * 32]
    assert [row.fingerprint for row in result.resolved_findings] == result.resolved
    assert result.resolved_findings == [resolved_a, resolved_b]
    assert [row.fingerprint for row in result.changed] == ["dd" * 32]
    assert result.changed[0].baseline_severity == Severity.LOW
    assert result.changed[0].severity == Severity.HIGH
    assert result.changed[0].baseline_kind == FindingKind.POTENTIAL
    assert result.changed[0].kind == FindingKind.CONFIRMED
    assert baseline.findings[0] == changed
    assert BUCKET_LIMITATION in comparison_limitations(baseline, current)


@pytest.mark.parametrize("field,value", [("severity", Severity.HIGH), ("kind", FindingKind.CONFIRMED)])
def test_each_changed_field_is_detected(field: str, value: object) -> None:
    row = _row("ab")
    current = row.model_copy(update={field: value})
    result = compare_reports(_report(row), _report(current))
    assert result.persisting == [row.fingerprint]
    assert len(result.changed) == 1


def test_version_mismatch_has_empty_sets_and_exact_note() -> None:
    baseline = _report(_row("ab"))
    current = _report(_row("cd")).model_copy(update={"fingerprint_version": "v2"})
    result = compare_reports(baseline, current)
    assert not (result.new or result.resolved or result.persisting or result.changed or result.resolved_findings)
    assert comparison_limitations(baseline, current) == [
        BUCKET_LIMITATION,
        "fingerprint versions differ: v1 vs v2",
    ]
    document = current.model_copy(
        update={
            "comparison": result,
            "limitations": comparison_limitations(baseline, current),
        }
    )
    assert "fingerprint versions differ: v1 vs v2" in JsonReportRenderer().render(document)
    markdown = MarkdownReportRenderer().render(document)
    assert "fingerprint versions differ: v1 vs v2" in markdown
    assert markdown.count("10-line buckets") == 1


def test_resolved_finding_details_render_in_markdown() -> None:
    baseline = _report(_row("ab", title="Resolved title"))
    current = _report()
    document = current.model_copy(
        update={"comparison": compare_reports(baseline, current)}
    )
    assert "### Resolved finding 1" in MarkdownReportRenderer().render(document)
    assert "Resolved title" in MarkdownReportRenderer().render(document)
    assert '"resolved_findings"' in JsonReportRenderer().render(document)


@pytest.mark.parametrize("value", ["", "v0", "V2", "v02", "2", "v2x"])
def test_invalid_version_is_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        ScanReport.model_validate({**_report().model_dump(), "fingerprint_version": value})
    with pytest.raises(ValidationError):
        Finding.model_validate({**_row("ab").model_dump(), "fingerprint_version": value})
