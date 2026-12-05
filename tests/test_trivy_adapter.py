"""Trivy adapter tests. A fake executable stands in for the real binary."""

from __future__ import annotations

import ast
import json
import signal
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sentinel import __version__
from sentinel.config import Authorization, DetectLimits, ScanConfig
from sentinel.engine import OUTSIDE_TARGET_REASON, run_scan
from sentinel.models import Confidence, FindingKind, Severity
from sentinel.protocols import ScanContext, ScanMode
from sentinel.recommendations import PATTERN_DISCLAIMER
from sentinel.sandbox.unavailable import UnavailableDynamicRuntime
from sentinel.scanners.trivy import (
    BUNDLE_LIMITATION,
    CONFIG_REASON,
    JSON_FLAG_REASON,
    LONG_PATH_REASON,
    MISSING_ID_REASON,
    MISSING_TARGET_REASON,
    NOFOLLOW_REASON,
    NON_JSON_REASON,
    NOT_FOUND_REASON,
    SEVERITY_REASON,
    VERSION_FAILED_REASON,
    VERSION_REQUIRED_REASON,
    TrivyScanner,
)

_CANARY = "CANARY-TRIVY-DOTFILE"
_CODE_CANARY = "USER-ROOT-CANARY-SNIPPET"
_SCRIPT = """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
row = {"argv": sys.argv[1:], "cwd": os.getcwd(), "env": dict(os.environ)}
with (here / "invocations.jsonl").open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(row) + "\\n")
args = sys.argv[1:]
if args == ["--version"]:
    sys.stdout.write((here / "version.txt").read_text(encoding="utf-8"))
    raise SystemExit(int((here / "version_code.txt").read_text(encoding="utf-8")))
if "--help" in args:
    sys.stdout.write((here / "help.txt").read_text(encoding="utf-8"))
    raise SystemExit(0)
stderr = here / "stderr.bin"
if stderr.is_file():
    sys.stderr.buffer.write(stderr.read_bytes())
sys.stdout.buffer.write((here / "stdout.bin").read_bytes())
raise SystemExit(int((here / "code.txt").read_text(encoding="utf-8")))
"""


def _help(
    *,
    config: bool = True,
    ignore: bool = True,
    secret: bool = True,
    format_long: bool = True,
    format_short: bool = True,
    extra: str = "",
) -> str:
    lines = ["Usage: trivy filesystem [flags] PATH"]
    if format_long or format_short:
        parts: list[str] = []
        if format_short:
            parts.append("-f,")
        if format_long:
            parts.append("--format")
        lines.append("  " + " ".join(parts) + " string   format")
    if ignore:
        lines.append("  -i, --ignorefile string   specify .trivyignore file")
    if secret:
        lines.append("      --secret-config string   secret config")
    if config:
        lines.append("  -c, --config string   config path")
    if extra:
        lines.append(extra)
    return "\n".join(lines) + "\n"


def _config() -> ScanConfig:
    return ScanConfig(
        detect=DetectLimits(),
        strict_tools=False,
        fail_on="none",
        history=False,
        semgrep_config=None,
        component_overrides=(),
        ignores=(),
    )


def _context(tmp_path: Path, *, target: Path | None = None) -> ScanContext:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    if target is None:
        target = tmp_path / "repo"
        target.mkdir(exist_ok=True)
    return ScanContext(
        scan_id=str(uuid.uuid4()),
        mode=ScanMode.STATIC,
        target=target,
        url=None,
        url_host=None,
        pinned_address=None,
        started_at=datetime.now(UTC),
        components=(),
        config=_config(),
        authorization=Authorization(attested=True),
        work_dir=work,
    )


def _run(ctx: ScanContext, scanner: TrivyScanner | None = None):
    return run_scan(
        ctx,
        (scanner or TrivyScanner(),),
        dynamic=UnavailableDynamicRuntime(),
        store=None,
    )


def _install_fake(
    tmp_path: Path,
    *,
    help_text: str,
    stdout: bytes = b'{"Results": []}\n',
    stderr: bytes = b"",
    code: int = 0,
    version: str = "Version: 0.76.2\n",
    version_code: int = 0,
) -> Path:
    folder = tmp_path / "fake-bin"
    folder.mkdir()
    script = folder / "trivy"
    script.write_text(_SCRIPT, encoding="utf-8")
    script.chmod(0o755)
    (folder / "help.txt").write_text(help_text, encoding="utf-8")
    (folder / "stdout.bin").write_bytes(stdout)
    (folder / "stderr.bin").write_bytes(stderr)
    (folder / "code.txt").write_text(f"{code}\n", encoding="utf-8")
    (folder / "version_code.txt").write_text(f"{version_code}\n", encoding="utf-8")
    (folder / "version.txt").write_text(version, encoding="utf-8")
    return script


def _use_fake(monkeypatch: pytest.MonkeyPatch, script: Path) -> None:
    monkeypatch.setattr(
        "sentinel.scanners.trivy.shutil.which",
        lambda name: str(script) if name == "trivy" else None,
    )


def _invocations(script: Path) -> list[dict[str, object]]:
    log = script.parent / "invocations.jsonl"
    if not log.is_file():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


def _scan_rows(script: Path) -> list[dict[str, object]]:
    return [
        row
        for row in _invocations(script)
        if isinstance(row["argv"], list) and "fs" in row["argv"] and "--help" not in row["argv"]
    ]


def _misconfig(
    rule_id: str = "DS-0002",
    *,
    title: str | None = "Image user should not be root",
    description: str | None = "Last user is root",
    severity: str | None = "HIGH",
    primary: str | None = "https://avd.aquasec.com/misconfig/ds-0002",
    start: object = 2,
    include_cause: bool = True,
) -> dict[str, object]:
    body: dict[str, object] = {
        "ID": rule_id,
        "References": ["https://example.com/not-copied"],
        "CauseMetadata": {
            "StartLine": start,
            "EndLine": 4,
            "Code": {"Lines": [{"Content": _CODE_CANARY}]},
        },
    }
    if title is not None:
        body["Title"] = title
    if description is not None:
        body["Description"] = description
    if severity is not None:
        body["Severity"] = severity
    if primary is not None:
        body["PrimaryURL"] = primary
    if not include_cause:
        del body["CauseMetadata"]
    return body


def _result(target: object, misconfigs: list[object], **extra: object) -> dict[str, object]:
    body: dict[str, object] = {"Target": target, "Misconfigurations": misconfigs}
    body.update(extra)
    return body


def _document(results: list[object]) -> bytes:
    return json.dumps({"Results": results}).encode()


def _ready(tmp_path: Path, payload: bytes, **kwargs: object) -> tuple[ScanContext, Path]:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "Dockerfile").write_text("FROM alpine:3.19\nUSER root\n", encoding="utf-8")
    script = _install_fake(tmp_path, help_text=_help(), stdout=payload, **kwargs)  # type: ignore[arg-type]
    return _context(tmp_path, target=root), script


def test_missing_binary_skips_without_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sentinel.scanners.trivy.shutil.which", lambda _name: None)
    report = _run(_context(tmp_path))
    assert report.findings == []
    assert report.scanners.executed == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NOT_FOUND_REASON, False)
    ]


def test_version_check_failure_does_not_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_help(), version_code=1)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (VERSION_FAILED_REASON, True)
    ]
    assert _scan_rows(script) == []


def test_version_mismatch_does_not_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_help(), version="Version: 0.77.0\n")
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path)
    scanner = TrivyScanner()
    probe = scanner.probe(ctx)
    report = _run(ctx, scanner)
    assert probe.available is False
    assert probe.failed is True
    assert probe.reason == VERSION_REQUIRED_REASON
    assert probe.version == "Version: 0.77.0"
    assert report.findings == []
    assert report.scanners.executed == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (VERSION_REQUIRED_REASON, True)
    ]
    assert _scan_rows(script) == []
    assert all(row["argv"] == ["--version"] for row in _invocations(script))


def test_empty_version_line_is_not_the_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_help(), version="\n")
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (VERSION_REQUIRED_REASON, True)
    ]
    assert _scan_rows(script) == []


def test_config_line_recognizes_the_long_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "Dockerfile").write_text("FROM alpine\n", encoding="utf-8")
    (root / "trivy.yaml").write_text(_CANARY + "\n", encoding="utf-8")
    (root / ".trivyignore").write_text(_CANARY + "\n", encoding="utf-8")
    (root / "trivy-secret.yaml").write_text(_CANARY + "\n", encoding="utf-8")
    script = _install_fake(tmp_path, help_text=_help(), stdout=_document([]))
    _use_fake(monkeypatch, script)
    monkeypatch.setenv("TRIVY_CONFIG", _CANARY)
    ctx = _context(tmp_path, target=root)
    report = _run(ctx)
    rows = _scan_rows(script)
    assert len(rows) == 1
    argv = rows[0]["argv"]
    assert argv == [
        "fs",
        "--scanners",
        "misconfig",
        "--format",
        "json",
        "--config=",
        "--ignorefile=",
        "--secret-config=",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        str(root),
    ]
    assert rows[0]["cwd"] == str(ctx.work_dir)
    env = rows[0]["env"]
    assert isinstance(env, dict)
    assert env["HOME"] == str(ctx.work_dir)
    assert "TRIVY_CONFIG" not in env
    assert _CANARY not in json.dumps(argv)
    assert report.scanners.executed[0].tool_version == "Version: 0.76.2"
    assert report.scanners.executed[0].rule_pack_version is None
    assert "--quiet" not in argv
    assert "--skip-db-update" not in argv
    assert "--offline-scan" not in argv
    assert "vuln" not in argv
    assert "secret" not in argv


def test_description_token_counts_as_the_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    help_text = _help(
        config=False,
        extra="  see the --config file",
    )
    script = _install_fake(tmp_path, help_text=help_text, stdout=_document([]))
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    root.mkdir()
    report = _run(_context(tmp_path, target=root))
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert "--config=" in argv
    assert report.scanners.executed[0].status == "executed"


def test_longer_config_token_does_not_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    help_text = _help(
        config=False,
        extra="      --config-file-schemas strings   paths",
    )
    script = _install_fake(tmp_path, help_text=help_text)
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "trivy.yaml").write_text(_CANARY + "\n", encoding="utf-8")
    report = _run(_context(tmp_path, target=root))
    assert _scan_rows(script) == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (CONFIG_REASON, False)
    ]
    assert _CANARY not in report.model_dump_json()


def test_short_config_token_alone_does_not_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    help_text = _help(config=False, extra="  -c string   config path")
    script = _install_fake(tmp_path, help_text=help_text)
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "trivy.yaml").write_text(_CANARY + "\n", encoding="utf-8")
    report = _run(_context(tmp_path, target=root))
    assert _scan_rows(script) == []
    assert report.scanners.skipped[0].reason == CONFIG_REASON


@pytest.mark.parametrize(
    ("flag", "filename", "where"),
    [
        ("config", "trivy.yaml", "target"),
        ("config", "trivy.yaml", "work"),
        ("ignore", ".trivyignore", "target"),
        ("secret", "trivy-secret.yaml", "target"),
    ],
)
def test_missing_disable_flag_and_dotfile_skips(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    flag: str,
    filename: str,
    where: str,
) -> None:
    help_text = _help(**{flag: False})
    script = _install_fake(tmp_path, help_text=help_text)
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path)
    folder = ctx.target if where == "target" else ctx.work_dir
    assert isinstance(folder, Path)
    (folder / filename).write_text(_CANARY + "\n", encoding="utf-8")
    report = _run(ctx)
    assert _scan_rows(script) == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (CONFIG_REASON, False)
    ]
    assert _CANARY not in report.model_dump_json()


def test_missing_disable_flags_without_dotfiles_still_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    help_text = _help(config=False, ignore=False, secret=False)
    script = _install_fake(tmp_path, help_text=help_text, stdout=_document([]))
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    root.mkdir()
    report = _run(_context(tmp_path, target=root))
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert "--config=" not in argv
    assert "--ignorefile=" not in argv
    assert "--secret-config=" not in argv
    assert "--skip-check-update" in argv
    assert "--skip-version-check" in argv
    assert "--disable-telemetry" in argv
    assert report.scanners.executed[0].status == "executed"


def test_missing_json_format_flag_does_not_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        help_text=_help(format_long=False, format_short=False),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    assert _scan_rows(script) == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (JSON_FLAG_REASON, False)
    ]


def test_short_format_flag_is_used_when_long_name_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        help_text=_help(format_long=False, format_short=True),
        stdout=_document([]),
    )
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    root.mkdir()
    _run(_context(tmp_path, target=root))
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert argv[argv.index("-f") + 1] == "json"
    assert "--format" not in argv


def test_dotfile_inside_git_does_not_block_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_help(config=False), stdout=_document([]))
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    nested = root / ".git"
    nested.mkdir(parents=True)
    (nested / "trivy.yaml").write_text(_CANARY + "\n", encoding="utf-8")
    report = _run(_context(tmp_path, target=root))
    assert len(_scan_rows(script)) == 1
    assert report.scanners.executed[0].status == "executed"


def test_ignore_file_at_depth_8_blocks_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_help(ignore=False))
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    root.mkdir()
    current = root
    for name in range(1, 9):
        current = current / str(name)
        current.mkdir()
    (current / ".trivyignore").write_text("x\n", encoding="utf-8")
    report = _run(_context(tmp_path, target=root))
    assert _scan_rows(script) == []
    assert report.scanners.skipped[0].reason == CONFIG_REASON


def test_ignore_file_past_depth_8_does_not_block_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_help(ignore=False), stdout=_document([]))
    _use_fake(monkeypatch, script)
    root = tmp_path / "repo"
    root.mkdir()
    current = root
    for name in range(1, 10):
        current = current / str(name)
        current.mkdir()
    (current / ".trivyignore").write_text("x\n", encoding="utf-8")
    report = _run(_context(tmp_path, target=root))
    assert len(_scan_rows(script)) == 1
    assert report.scanners.executed[0].status == "executed"


def test_outside_symlink_skips_before_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path.parent / f"sentinel-outside-{uuid.uuid4().hex}"
    outside.write_text(_CANARY + "\n", encoding="utf-8")
    script = _install_fake(tmp_path, help_text=_help())
    _use_fake(monkeypatch, script)
    try:
        (root / "linked").symlink_to(outside)
        report = _run(_context(tmp_path, target=root))
    finally:
        outside.unlink(missing_ok=True)
    assert report.findings == []
    assert report.scanners.executed == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NOFOLLOW_REASON, False)
    ]
    assert _scan_rows(script) == []
    assert _CANARY not in report.model_dump_json()


def test_nofollow_token_from_help_is_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path.parent / f"sentinel-outside-{uuid.uuid4().hex}"
    outside.write_text(_CANARY + "\n", encoding="utf-8")
    help_text = _help(extra="  -X, --no-follow   do not follow symlinks")
    script = _install_fake(tmp_path, help_text=help_text, stdout=_document([]))
    _use_fake(monkeypatch, script)
    try:
        (root / "linked").symlink_to(outside)
        report = _run(_context(tmp_path, target=root))
    finally:
        outside.unlink(missing_ok=True)
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert "-X" in argv
    assert report.scanners.executed[0].status == "executed"
    assert _CANARY not in report.model_dump_json()


def test_finding_mapping_uses_existing_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result(
                "Dockerfile",
                [
                    _misconfig("DS-0002"),
                    _misconfig("DS-0026", severity="LOW", start=11),
                ],
                Vulnerabilities=[{"VulnerabilityID": "CVE-2020-0001"}],
                Secrets=[{"RuleID": "aws-secret"}],
            )
        ]
    )
    ctx, script = _ready(tmp_path, payload, code=1)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.scanners.executed[0].status == "executed"
    assert [item.evidence.rule_id for item in report.findings] == ["DS-0002", "DS-0026"]
    finding = report.findings[0]
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.MEDIUM
    assert finding.kind == FindingKind.MISCONFIGURATION
    assert finding.title == "Image user should not be root"
    assert finding.explanation == "Last user is root"
    assert finding.location.path == "Dockerfile"
    assert finding.location.line == 2
    assert finding.location.end_line is None
    assert finding.cve is None
    assert finding.cwe is None
    assert finding.evidence.summary == "trivy misconfig DS-0002"
    assert finding.evidence.snippet is None
    assert finding.evidence.scanner == "trivy"
    assert finding.evidence.scanner_version == __version__
    assert finding.scanner == "trivy"
    assert finding.scanner_version == __version__
    assert finding.false_positive_notes == PATTERN_DISCLAIMER
    assert finding.remediation.why_dangerous == PATTERN_DISCLAIMER
    assert finding.references == ["https://avd.aquasec.com/misconfig/ds-0002"]
    dumped = report.model_dump_json()
    assert _CODE_CANARY not in dumped
    assert "https://example.com/not-copied" not in dumped
    assert "CVE-2020-0001" not in dumped
    assert "aws-secret" not in dumped


@pytest.mark.parametrize(
    ("severity", "expected", "confidence"),
    [
        ("CRITICAL", Severity.CRITICAL, Confidence.MEDIUM),
        ("HIGH", Severity.HIGH, Confidence.MEDIUM),
        ("MEDIUM", Severity.MEDIUM, Confidence.MEDIUM),
        ("LOW", Severity.LOW, Confidence.MEDIUM),
        ("UNKNOWN", Severity.INFORMATIONAL, Confidence.LOW),
    ],
)
def test_severity_tokens_map_exactly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    severity: str,
    expected: Severity,
    confidence: Confidence,
) -> None:
    payload = _document([_result("Dockerfile", [_misconfig(severity=severity)])])
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings[0].severity == expected
    assert report.findings[0].confidence == confidence


def test_unrecognized_severity_drops_only_that_misconfiguration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result(
                "Dockerfile",
                [_misconfig("DS-KEEP"), _misconfig("DS-BAD", severity="high")],
            )
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.evidence.rule_id for item in report.findings] == ["DS-KEEP"]
    assert SEVERITY_REASON in report.limitations


def test_title_and_explanation_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result(
                "Dockerfile",
                [
                    _misconfig("ONLY-ID", title=None, description=None),
                    _misconfig("TITLE", title="Hello", description=None),
                    _misconfig("BOTH", title="Title", description="Body"),
                ],
            )
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    by_id = {item.evidence.rule_id: item for item in report.findings}
    assert by_id["ONLY-ID"].title == "ONLY-ID"
    assert by_id["ONLY-ID"].explanation == "ONLY-ID"
    assert by_id["TITLE"].title == "Hello"
    assert by_id["TITLE"].explanation == "Hello"
    assert by_id["BOTH"].title == "Title"
    assert by_id["BOTH"].explanation == "Body"


def test_explanation_is_capped_at_2000(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [_result("Dockerfile", [_misconfig(description="d" * 2001)])]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert len(report.findings[0].explanation) == 2000


def test_http_and_overlong_primary_url_are_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result(
                "Dockerfile",
                [
                    _misconfig("HTTP", primary="http://example.com/a"),
                    _misconfig("LONG", primary="https://" + ("a" * 500)),
                ],
            )
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.references for item in report.findings] == [[], []]


def test_start_line_below_one_stays_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result(
                "Dockerfile",
                [
                    _misconfig("ZERO", start=0),
                    _misconfig("BOOL", start=True),
                    _misconfig("MISSING", include_cause=False),
                ],
            )
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.location.line for item in report.findings] == [None, None, None]
    assert "finding dropped, invalid line" not in report.limitations


def test_missing_rule_id_drops_only_that_item(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = _misconfig("   ")
    payload = _document([_result("Dockerfile", [bad, _misconfig("DS-KEEP")])])
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.evidence.rule_id for item in report.findings] == ["DS-KEEP"]
    assert MISSING_ID_REASON in report.limitations


def test_non_json_is_a_failed_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, script = _ready(tmp_path, b"not-json", code=2)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NON_JSON_REASON, True)
    ]


@pytest.mark.parametrize(
    "payload",
    [
        b'{"results": []}\n',
        json.dumps(
            {"results": [_result("Dockerfile", [_misconfig("DS-HIDDEN")])]}
        ).encode(),
    ],
)
def test_lowercase_results_key_is_a_failed_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NON_JSON_REASON, True)
    ]
    assert "DS-HIDDEN" not in report.model_dump_json()


@pytest.mark.parametrize(
    "payload",
    [
        b"{}\n",
        b'{"Results": null}\n',
    ],
)
def test_missing_or_null_results_are_an_empty_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert report.scanners.skipped == []
    assert report.scanners.executed[0].status == "executed"
    assert report.scanners.executed[0].finding_count == 0
    assert BUNDLE_LIMITATION not in report.limitations


def test_clean_trivy_document_records_the_embedded_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = (
        b'{"SchemaVersion":2,"Trivy":{"Version":"0.76.2"},'
        b'"ReportID":"6f1c2a40-7b4e-4d1a-9c3e-1a2b3c4d5e6f",'
        b'"CreatedAt":"2026-12-01T16:32:08+03:30",'
        b'"ArtifactName":"repo","ArtifactType":"filesystem"}\n'
    )
    stderr = (
        "INFO [misconfig] Misconfiguration scanning is enabled\n"
        "INFO [checks-client] No downloadable checks were loaded as "
        "--skip-check-update is enabled, loading from existing cache...\n"
        "ERROR [misconfig] Falling back to embedded checks "
        'err="failed to check cache: cache does not exist"\n'
    )
    ctx, script = _ready(tmp_path, payload, code=0, stderr=stderr.encode())
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert report.scanners.skipped == []
    assert report.scanners.executed[0].status == "executed"
    assert report.scanners.executed[0].finding_count == 0
    assert report.scanners.executed[0].reason is None
    assert report.limitations == [BUNDLE_LIMITATION]


@pytest.mark.parametrize(
    "payload",
    [
        b"[]\n",
        b"null\n",
        b'"text"\n',
        b"1\n",
    ],
)
def test_non_object_json_is_a_failed_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NON_JSON_REASON, True)
    ]


@pytest.mark.parametrize(
    "payload",
    [
        b'{"Results": {}}\n',
        b'{"Results": "Dockerfile"}\n',
        b'{"Results": 1}\n',
        b'{"Results": false}\n',
    ],
)
def test_invalid_results_type_is_a_failed_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NON_JSON_REASON, True)
    ]
    assert BUNDLE_LIMITATION not in report.limitations


@pytest.mark.parametrize(
    "payload",
    [
        b"{}\n",
        b'{"Results": null}\n',
    ],
)
def test_nonzero_exit_without_a_results_list_stays_a_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    stderr = b"ERROR [misconfig] Falling back to embedded checks\n"
    ctx, script = _ready(tmp_path, payload, code=2, stderr=stderr)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NON_JSON_REASON, True)
    ]
    assert BUNDLE_LIMITATION not in report.limitations


def test_fallback_line_keeps_findings_and_records_the_limitation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stderr = (
        "ERROR [misconfig] Falling back to embedded checks "
        'err="failed to download checks bundle: dial tcp: connection refused"\n'
    )
    payload = _document([_result("Dockerfile", [_misconfig()])])
    ctx, script = _ready(tmp_path, payload, stderr=stderr.encode())
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.evidence.rule_id for item in report.findings] == ["DS-0002"]
    assert report.limitations == [BUNDLE_LIMITATION]
    assert report.scanners.skipped == []
    assert "dial tcp" not in report.model_dump_json()
    assert "connection refused" not in report.model_dump_json()


def test_dial_tcp_alone_is_not_a_database_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document([_result("Dockerfile", [_misconfig()])])
    ctx, script = _ready(
        tmp_path,
        payload,
        stderr=b"dial tcp 127.0.0.1:443: connection refused\n",
    )
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.evidence.rule_id for item in report.findings] == ["DS-0002"]
    assert BUNDLE_LIMITATION not in report.limitations
    assert report.scanners.skipped == []


def test_absolute_inside_path_is_relativized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    docker = root / "Dockerfile"
    docker.write_text("FROM alpine\n", encoding="utf-8")
    payload = _document([_result(str(docker.resolve()), [_misconfig()])])
    script = _install_fake(tmp_path, help_text=_help(), stdout=payload)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings[0].location.path == "Dockerfile"


def test_escaping_path_fails_the_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "Dockerfile").write_text("FROM alpine\n", encoding="utf-8")
    payload = _document(
        [
            _result("Dockerfile", [_misconfig("DS-KEEP")]),
            _result("../../etc/passwd", [_misconfig("DS-OUT")]),
        ]
    )
    script = _install_fake(tmp_path, help_text=_help(), stdout=payload)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings == []
    assert report.scanners.executed[0].status == "failed"
    assert report.scanners.executed[0].finding_count == 0
    assert report.scanners.executed[0].reason == OUTSIDE_TARGET_REASON
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (OUTSIDE_TARGET_REASON, True)
    ]
    assert "dropped 1 tool paths outside target" in report.limitations
    assert "DS-KEEP" not in report.model_dump_json()


def test_nul_backslash_and_empty_targets_drop_only_that_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result("Dockerfile", [_misconfig("DS-KEEP")]),
            _result("bad\x00name", [_misconfig("DS-NUL")]),
            _result("bad\\name", [_misconfig("DS-SLASH")]),
            _result("", [_misconfig("DS-EMPTY")]),
            _result(None, [_misconfig("DS-MISSING")]),
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.evidence.rule_id for item in report.findings] == ["DS-KEEP"]
    assert "refused NUL in path" in report.limitations
    assert "refused backslash in path" in report.limitations
    assert "refused empty path" in report.limitations
    assert MISSING_TARGET_REASON in report.limitations
    assert OUTSIDE_TARGET_REASON not in report.model_dump_json()


def test_long_inside_path_drops_only_that_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result("Dockerfile", [_misconfig("DS-KEEP")]),
            _result("a" * 1025, [_misconfig("DS-LONG")]),
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert [item.evidence.rule_id for item in report.findings] == ["DS-KEEP"]
    assert LONG_PATH_REASON in report.limitations


def test_long_outside_path_fails_with_no_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result("Dockerfile", [_misconfig("DS-KEEP")]),
            _result("/" + ("b" * 1024), [_misconfig("DS-OUT")]),
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert "DS-KEEP" not in report.model_dump_json()
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (OUTSIDE_TARGET_REASON, True)
    ]


def test_drive_path_fails_the_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _document(
        [
            _result("Dockerfile", [_misconfig("DS-KEEP")]),
            _result("C:/Windows/secret", [_misconfig("DS-DRIVE")]),
        ]
    )
    ctx, script = _ready(tmp_path, payload)
    _use_fake(monkeypatch, script)
    report = _run(ctx)
    assert report.findings == []
    assert report.scanners.skipped[0].reason == OUTSIDE_TARGET_REASON
    assert report.scanners.skipped[0].failed is True
    assert "DS-KEEP" not in report.model_dump_json()


def test_timeout_is_300_and_reraises_after_killpg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[list[str], dict[str, object], int | None]] = []
    killed: list[tuple[int, int]] = []

    class _Process:
        def __init__(self, argv: list[str], **kwargs: object) -> None:
            self.argv = list(argv)
            self.kwargs = kwargs
            self.pid = 424242
            self.returncode = 0

        def communicate(self, timeout: int | None = None) -> tuple[bytes, bytes]:
            calls.append((self.argv, self.kwargs, timeout))
            if self.argv[1:] == ["--version"]:
                return b"Version: 0.76.2\n", b""
            if "--help" in self.argv:
                return _help().encode(), b""
            raise subprocess.TimeoutExpired(self.argv, timeout)

        def wait(self, timeout: int | None = None) -> int:
            del timeout
            self.returncode = -9
            return -9

        def kill(self) -> None:
            self.returncode = -9

    monkeypatch.setattr("sentinel.scanners.trivy.subprocess.Popen", _Process)
    monkeypatch.setattr("sentinel.scanners.trivy.shutil.which", lambda _name: "/usr/bin/trivy")
    monkeypatch.setattr(
        "sentinel.scanners.trivy.os.killpg",
        lambda pid, sig: killed.append((pid, sig)),
    )
    monkeypatch.setenv("TRIVY_PASSWORD", "should-not-leak")
    report = _run(_context(tmp_path), TrivyScanner())
    scan_calls = [item for item in calls if "--scanners" in item[0]]
    assert len(scan_calls) == 1
    argv, kwargs, timeout = scan_calls[0]
    assert timeout == 300
    assert kwargs["start_new_session"] is True
    assert kwargs["cwd"] == tmp_path / "work"
    env = kwargs["env"]
    assert isinstance(env, dict)
    assert env["HOME"] == str(tmp_path / "work")
    assert "TRIVY_PASSWORD" not in env
    assert "--skip-check-update" in argv
    assert "--skip-version-check" in argv
    assert "--disable-telemetry" in argv
    assert killed == [(424242, signal.SIGKILL)]
    assert report.findings == []
    assert report.scanners.skipped[0].reason == "timeout after 300s"
    assert report.scanners.skipped[0].failed is True
    assert "trivy timed out" not in report.model_dump_json()


def test_adapter_attributes_match_the_registry_contract() -> None:
    scanner = TrivyScanner()
    assert scanner.name == "trivy"
    assert scanner.version == __version__
    assert scanner.timeout_s == 300
    assert scanner.rule_pack_version is None
    assert scanner.modes == frozenset({"static"})
    assert scanner.scope.value == "root"


def test_adapter_source_does_not_import_history_or_docker() -> None:
    source = Path(__file__).resolve().parents[1] / "src" / "sentinel" / "scanners" / "trivy.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert "sentinel.history" not in imported
    assert "sentinel.history.store" not in imported
    assert "docker" not in imported
    text = source.read_text(encoding="utf-8")
    assert "--skip-db-update" not in text
    assert "--offline-scan" not in text
    assert "--skip-check-update" in text
    assert "--skip-version-check" in text
    assert "--disable-telemetry" in text
