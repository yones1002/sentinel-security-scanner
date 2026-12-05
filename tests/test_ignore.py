"""Operator fingerprint ignores. Scanners here are fakes. No network and no Docker."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sentinel.cli import _meets_threshold
from sentinel.config import (
    Authorization,
    DetectLimits,
    IgnoreRule,
    ScanConfig,
    load_scan_config,
)
from sentinel.engine import run_scan
from sentinel.errors import UsageError
from sentinel.fingerprint import fingerprint
from sentinel.history.store import open_history
from sentinel.models import (
    Evidence,
    Finding,
    FindingKind,
    Location,
    Recommendation,
    ScanReport,
    Severity,
    Totals,
)
from sentinel.protocols import (
    ComponentScanTarget,
    ProbeResult,
    ScanContext,
    ScanMode,
    ScannerScope,
    ScanPluginResult,
)
from sentinel.sandbox.unavailable import UnavailableDynamicRuntime

_VERSION = "1.2.3"
_SUPPLIED = "ab" * 32
_FINGERPRINT_MESSAGE = "ignore fingerprint must be 64 lowercase hex characters"


class FakeScanner:
    """In-process scanner double. It does not start a tool."""

    def __init__(self, findings: tuple[Finding, ...]) -> None:
        self.name = "fake"
        self.version = _VERSION
        self.rule_pack_version = None
        self.timeout_s = 30
        self.modes = frozenset({"static"})
        self.scope = ScannerScope.ROOT
        self._findings = findings

    def probe(self, ctx: ScanContext) -> ProbeResult:
        del ctx
        return ProbeResult(True, None, None)

    def supports(self, component: object) -> bool:
        del component
        return True

    def scan(self, ctx: ScanContext, target: ComponentScanTarget) -> ScanPluginResult:
        del ctx, target
        return ScanPluginResult(findings=self._findings)


def _config(**kwargs: object) -> ScanConfig:
    values: dict[str, object] = {
        "detect": DetectLimits(),
        "strict_tools": False,
        "fail_on": "none",
        "history": False,
        "semgrep_config": None,
        "component_overrides": (),
        "ignores": (),
        "confirm_ambiguous_reads": False,
    }
    values.update(kwargs)
    return ScanConfig(**values)  # type: ignore[arg-type]


def _context(tmp_path: Path, **kwargs: object) -> ScanContext:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    target = kwargs.pop("target", None)
    if not isinstance(target, Path):
        target = tmp_path / "repo"
        target.mkdir(exist_ok=True)
    values: dict[str, object] = {
        "scan_id": str(uuid.uuid4()),
        "mode": ScanMode.STATIC,
        "target": target,
        "url": None,
        "url_host": None,
        "pinned_address": None,
        "started_at": datetime.now(UTC),
        "components": (),
        "config": _config(),
        "authorization": Authorization(attested=True),
        "work_dir": work,
        "dynamic_session": None,
    }
    values.update(kwargs)
    return ScanContext(**values)  # type: ignore[arg-type]


def _finding(
    *,
    path: str = "notes.txt",
    line: int | None = 1,
    rule_id: str = "rule.one",
    severity: Severity = Severity.LOW,
    fingerprint_hex: str = _SUPPLIED,
) -> Finding:
    return Finding(
        id=str(uuid.uuid4()),
        fingerprint=fingerprint_hex,
        title="A pattern matched",
        severity=severity,
        confidence="high",
        kind=FindingKind.POTENTIAL,
        location=Location(path=path, line=line),
        explanation="The scanner reported this pattern.",
        evidence=Evidence(
            scanner="fake",
            scanner_version=_VERSION,
            summary="Pattern text without a secret.",
            rule_id=rule_id,
        ),
        remediation=Recommendation(
            what_is_wrong="A pattern matched in the tree.",
            why_dangerous="The match can still be a false positive.",
            where=path,
            recommended_fix="Review the match and remove it if it is real.",
            how_to_verify="Re-run the scan and confirm the rule is absent.",
        ),
        references=[],
        scanner="fake",
        scanner_version=_VERSION,
        false_positive_notes="A fixture match is still a match.",
        component_id="scanner-supplied",
    )


def _engine_digest(finding: Finding, component_id: str = ".") -> str:
    stamped = finding.model_copy(
        update={"component_id": component_id, "fingerprint_version": "v1"}
    )
    return fingerprint(stamped)


def _write(root: Path, relative: str) -> None:
    path = root.joinpath(*relative.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("package main\n", encoding="utf-8")


def _run(
    ctx: ScanContext,
    findings: tuple[Finding, ...],
    *,
    extra_limitations: tuple[str, ...] = (),
    store: object | None = None,
) -> ScanReport:
    return run_scan(
        ctx,
        (FakeScanner(findings),),
        dynamic=UnavailableDynamicRuntime(),
        store=store,
        extra_limitations=extra_limitations,
    )


def _suppressed(limitations: list[str]) -> list[str]:
    return [line for line in limitations if line.startswith("suppressed fingerprint ")]


def _ignore_table(fingerprint_hex: str, reason: str) -> str:
    return f'[[ignore]]\nfingerprint = "{fingerprint_hex}"\nreason = "{reason}"\n'


def _repo(tmp_path: Path, *paths: str) -> Path:
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    for relative in paths or ("notes.txt",):
        _write(root, relative)
    return root


def test_matching_fingerprint_is_removed_from_the_report(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    finding = _finding()
    digest = _engine_digest(finding)
    assert digest != _SUPPLIED
    reason = "accepted risk, ticket OPS-123"
    ctx = _context(
        tmp_path,
        target=root,
        config=_config(ignores=(IgnoreRule(fingerprint=digest, reason=reason),)),
    )
    report = _run(ctx, (finding,), extra_limitations=("config note",))
    assert report.findings == []
    assert report.totals == Totals()
    assert _suppressed(report.limitations) == [f"suppressed fingerprint {digest} ({reason})"]
    assert report.limitations[-1] == "config note"
    assert report.scanners.executed[0].finding_count == 1
    assert ctx.config.ignores == (IgnoreRule(fingerprint=digest, reason=reason),)


def test_non_matching_fingerprint_stays_in_the_report(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    finding = _finding()
    digest = _engine_digest(finding)
    unrelated = "cd" * 32
    ctx = _context(
        tmp_path,
        target=root,
        config=_config(
            ignores=(
                IgnoreRule(fingerprint=unrelated, reason="different finding"),
                IgnoreRule(fingerprint=_SUPPLIED, reason="scanner supplied value"),
            )
        ),
    )
    report = _run(ctx, (finding,))
    assert len(report.findings) == 1
    kept = report.findings[0]
    assert kept.fingerprint == digest
    assert kept.component_id == "."
    assert kept.severity == Severity.LOW
    assert kept.location.path == "notes.txt"
    assert kept.evidence.rule_id == "rule.one"
    assert kept.title == "A pattern matched"
    assert _suppressed(report.limitations) == []
    assert report.totals == Totals(low=1)


def test_mixed_fingerprints_drop_only_ignored_findings(tmp_path: Path) -> None:
    root = _repo(tmp_path, "a.txt", "b.txt", "c.txt")
    high = _finding(path="a.txt", rule_id="rule.high", severity=Severity.HIGH)
    medium = _finding(path="b.txt", rule_id="rule.medium", severity=Severity.MEDIUM)
    low = _finding(path="c.txt", rule_id="rule.low", severity=Severity.LOW)
    high_digest = _engine_digest(high)
    medium_digest = _engine_digest(medium)
    low_digest = _engine_digest(low)
    assert len({high_digest, medium_digest, low_digest}) == 3
    unused = "ef" * 32
    ctx = _context(
        tmp_path,
        target=root,
        config=_config(
            ignores=(
                IgnoreRule(fingerprint=high_digest, reason="drop high"),
                IgnoreRule(fingerprint=low_digest, reason="drop low"),
                IgnoreRule(fingerprint=unused, reason="unused rule"),
            )
        ),
    )
    report = _run(ctx, (low, high, medium))
    assert [item.evidence.rule_id for item in report.findings] == ["rule.medium"]
    assert [item.fingerprint for item in report.findings] == [medium_digest]
    assert report.totals == Totals(medium=1)
    assert _suppressed(report.limitations) == [
        f"suppressed fingerprint {high_digest} (drop high)",
        f"suppressed fingerprint {low_digest} (drop low)",
    ]
    assert "unused rule" not in "\n".join(report.limitations)
    assert report.scanners.executed[0].finding_count == 3
    assert [rule.fingerprint for rule in ctx.config.ignores] == [
        high_digest,
        low_digest,
        unused,
    ]


def test_in_repo_ignore_cannot_remove_a_finding(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    finding = _finding()
    digest = _engine_digest(finding)
    (root / "sentinel.toml").write_text(_ignore_table(digest, "accepted"), encoding="utf-8")
    loaded = load_scan_config(root / "sentinel.toml", target=root)
    assert loaded.config.ignores == ()
    assert loaded.limitations == ("in-repo sentinel.toml attempted to set ignore; ignored",)
    ctx = _context(tmp_path, target=root, config=loaded.config)
    report = _run(ctx, (finding,), extra_limitations=loaded.limitations)
    assert [item.fingerprint for item in report.findings] == [digest]
    assert report.totals == Totals(low=1)
    assert _suppressed(report.limitations) == []
    assert loaded.limitations[0] in report.limitations


def test_outside_config_applies_the_ignore(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    finding = _finding()
    digest = _engine_digest(finding)
    reason = "accepted risk, ticket OPS-123"
    path = tmp_path / "operator.toml"
    path.write_text(_ignore_table(digest, reason), encoding="utf-8")
    loaded = load_scan_config(path, target=root)
    assert loaded.limitations == ()
    assert loaded.config.ignores == (IgnoreRule(fingerprint=digest, reason=reason),)
    ctx = _context(tmp_path, target=root, config=loaded.config)
    report = _run(ctx, (finding,))
    assert report.findings == []
    assert report.totals == Totals()
    assert _suppressed(report.limitations) == [f"suppressed fingerprint {digest} ({reason})"]
    assert report.scanners.executed[0].finding_count == 1


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("uppercase", _FINGERPRINT_MESSAGE),
        ("short", _FINGERPRINT_MESSAGE),
        ("long", _FINGERPRINT_MESSAGE),
        ("regex", _FINGERPRINT_MESSAGE),
        ("empty-reason", "ignore reason is required"),
        ("missing-reason", "ignore reason is required"),
        ("unknown-key", "unknown config key: ticket"),
        ("string-table", "ignore must be a table array"),
        ("scalar-row", "ignore must be a table array"),
    ],
)
def test_invalid_ignore_config_is_rejected(tmp_path: Path, case: str, message: str) -> None:
    valid = "ab" * 32
    bodies = {
        "uppercase": _ignore_table("AB" * 32, "accepted"),
        "short": _ignore_table("ab" * 31, "accepted"),
        "long": _ignore_table(("ab" * 32) + "a", "accepted"),
        "regex": '[[ignore]]\nfingerprint = ".*"\nreason = "accepted"\n',
        "empty-reason": _ignore_table(valid, ""),
        "missing-reason": f'[[ignore]]\nfingerprint = "{valid}"\n',
        "unknown-key": _ignore_table(valid, "accepted") + 'ticket = "OPS-1"\n',
        "string-table": 'ignore = "fingerprint"\n',
        "scalar-row": f'ignore = ["{valid}"]\n',
    }
    root = _repo(tmp_path)
    path = tmp_path / "operator.toml"
    path.write_text(bodies[case], encoding="utf-8")
    with pytest.raises(UsageError, match=message):
        load_scan_config(path, target=root)


def test_fail_on_sees_only_remaining_findings(tmp_path: Path) -> None:
    root = _repo(tmp_path, "a.txt", "b.txt")
    high = _finding(path="a.txt", rule_id="rule.high", severity=Severity.HIGH)
    low = _finding(path="b.txt", rule_id="rule.low", severity=Severity.LOW)
    high_digest = _engine_digest(high)
    open_report = _run(
        _context(tmp_path, target=root, config=_config(fail_on="high")),
        (high, low),
    )
    assert _meets_threshold(open_report.findings, "high") is True
    ignored = _run(
        _context(
            tmp_path,
            target=root,
            config=_config(
                fail_on="high",
                ignores=(IgnoreRule(fingerprint=high_digest, reason="accepted risk"),),
            ),
        ),
        (high, low),
    )
    assert [item.evidence.rule_id for item in ignored.findings] == ["rule.low"]
    assert ignored.totals == Totals(low=1)
    assert _meets_threshold(ignored.findings, "high") is False
    assert _meets_threshold(ignored.findings, "low") is True


def test_history_stores_only_remaining_findings(tmp_path: Path) -> None:
    root = _repo(tmp_path, "a.txt", "b.txt")
    high = _finding(path="a.txt", rule_id="rule.high", severity=Severity.HIGH)
    low = _finding(path="b.txt", rule_id="rule.low", severity=Severity.LOW)
    high_digest = _engine_digest(high)
    low_digest = _engine_digest(low)
    reason = "accepted risk"
    ctx = _context(
        tmp_path,
        target=root,
        config=_config(
            history=True,
            ignores=(IgnoreRule(fingerprint=high_digest, reason=reason),),
        ),
    )
    store = open_history(tmp_path / "history.db")
    report = _run(ctx, (high, low), store=store)
    assert [item.fingerprint for item in report.findings] == [low_digest]
    loaded = store.load(ctx.scan_id)
    assert [item.fingerprint for item in loaded.findings] == [low_digest]
    assert [item.evidence.rule_id for item in loaded.findings] == ["rule.low"]
    assert loaded.totals == Totals(low=1)
    assert loaded.scanners.executed[0].finding_count == 2
    assert _suppressed(loaded.limitations) == [
        f"suppressed fingerprint {high_digest} ({reason})"
    ]
    assert high_digest not in {item.fingerprint for item in loaded.findings}


def test_first_ignore_rule_supplies_the_limitation_reason(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    finding = _finding()
    digest = _engine_digest(finding)
    unused = "cd" * 32
    path = tmp_path / "operator.toml"
    path.write_text(
        _ignore_table(digest, "accepted risk")
        + _ignore_table(digest, "later note")
        + _ignore_table(unused, "unused rule"),
        encoding="utf-8",
    )
    loaded = load_scan_config(path, target=root)
    assert [(rule.fingerprint, rule.reason) for rule in loaded.config.ignores] == [
        (digest, "accepted risk"),
        (digest, "later note"),
        (unused, "unused rule"),
    ]
    ctx = _context(tmp_path, target=root, config=loaded.config)
    report = _run(ctx, (finding,))
    assert report.findings == []
    assert _suppressed(report.limitations) == [
        f"suppressed fingerprint {digest} (accepted risk)"
    ]
    joined = "\n".join(report.limitations)
    assert "later note" not in joined
    assert "unused rule" not in joined
    assert [rule.reason for rule in ctx.config.ignores] == [
        "accepted risk",
        "later note",
        "unused rule",
    ]


def test_collapsed_row_count_survives_suppression(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    first = _finding()
    second = _finding()
    digest = _engine_digest(first)
    assert _engine_digest(second) == digest
    ctx = _context(
        tmp_path,
        target=root,
        config=_config(ignores=(IgnoreRule(fingerprint=digest, reason="accepted risk"),)),
    )
    report = _run(ctx, (first, second))
    assert report.findings == []
    assert report.totals == Totals()
    assert report.scanners.executed[0].finding_count == 1
    assert report.limitations.count("duplicate finding collapsed for fake rule.one") == 1
    assert _suppressed(report.limitations) == [
        f"suppressed fingerprint {digest} (accepted risk)"
    ]
