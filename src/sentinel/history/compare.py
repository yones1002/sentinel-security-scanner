"""Pure fingerprint comparison of two scan reports."""

from __future__ import annotations

from sentinel.fingerprint import fingerprint_versions_differ
from sentinel.models import ChangedFinding, Comparison, ScanReport

BUCKET_LIMITATION = (
    "fingerprints use 10-line buckets; moving across a bucket boundary "
    "can appear as resolved and new"
)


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
    return Comparison(
        baseline_scan_id=baseline.scan_id,
        new=sorted(now.keys() - old.keys()),
        resolved=sorted(old.keys() - now.keys()),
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
        resolved_findings=[old[key] for key in sorted(old.keys() - now.keys())],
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
