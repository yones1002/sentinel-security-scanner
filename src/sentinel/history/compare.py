"""Pure fingerprint comparison of two scan reports."""

from __future__ import annotations

from sentinel.fingerprint import fingerprint_versions_differ
from sentinel.models import ChangedFinding, Comparison, Finding, ScanReport

BUCKET_LIMITATION = (
    "fingerprints use 10-line buckets; moving across a bucket boundary "
    "can appear as resolved and new"
)


def _assess_absence(
    findings: dict[str, Finding], other: dict[str, Finding], report: ScanReport,
) -> tuple[list[str], int]:
    """Only infer absence for scanners with no skipped or failed invocation."""
    completed = {row.name for row in report.scanners.executed if row.status == "executed"}
    incomplete = {row.name for row in report.scanners.executed if row.status != "executed"}
    incomplete.update(row.name for row in report.scanners.skipped)
    covered = completed - incomplete

    unmatched = findings.keys() - other.keys()
    comparable = sorted(key for key in unmatched if findings[key].scanner in covered)
    return comparable, len(unmatched) - len(comparable)


def compare_reports(baseline: ScanReport, current: ScanReport) -> Comparison:
    """Compare canonical identities without changing either report."""
    if not isinstance(baseline, ScanReport) or not isinstance(current, ScanReport):
        raise TypeError("baseline and current must be ScanReport objects")
    if baseline.fingerprint_version != current.fingerprint_version:
        return Comparison(
            baseline_scan_id=baseline.scan_id,
            new=[], resolved=[], persisting=[], changed=[], resolved_findings=[],
        )
    old = {finding.fingerprint: finding for finding in baseline.findings}
    now = {finding.fingerprint: finding for finding in current.findings}
    shared = sorted(old.keys() & now.keys())
    new, _ = _assess_absence(now, old, baseline)
    resolved, _ = _assess_absence(old, now, current)
    return Comparison(
        baseline_scan_id=baseline.scan_id,
        new=new,
        resolved=resolved,
        persisting=shared,
        changed=[
            ChangedFinding(
                fingerprint=key,
                baseline_severity=old[key].severity,
                severity=now[key].severity,
                baseline_kind=old[key].kind,
                kind=now[key].kind,
            )
            for key in shared
            if old[key].severity != now[key].severity or old[key].kind != now[key].kind
        ],
        resolved_findings=[old[key] for key in resolved],
    )


def comparison_limitations(baseline: ScanReport, current: ScanReport) -> list[str]:
    """Return report-level notes shared by JSON and Markdown."""
    notes = [BUCKET_LIMITATION]
    if baseline.fingerprint_version != current.fingerprint_version:
        notes.append(
            fingerprint_versions_differ(
                baseline.fingerprint_version, current.fingerprint_version
            )
        )
        return notes

    old = {finding.fingerprint: finding for finding in baseline.findings}
    now = {finding.fingerprint: finding for finding in current.findings}
    _, unverified_new = _assess_absence(now, old, baseline)
    _, unverified_resolved = _assess_absence(old, now, current)
    if unverified_new:
        notes.append(
            f"comparison: {unverified_new} current finding(s) not classified as new "
            "because the baseline scan lacks complete scanner coverage"
        )
    if unverified_resolved:
        notes.append(
            f"comparison: {unverified_resolved} baseline finding(s) not classified as resolved "
            "because the current scan lacks complete scanner coverage"
        )
    return notes
