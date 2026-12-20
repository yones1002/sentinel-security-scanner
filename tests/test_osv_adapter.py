"""OSV-Scanner adapter tests. A fake executable stands in for the real binary."""

from __future__ import annotations

import ast
import json
import signal
import subprocess
import uuid
from dataclasses import replace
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
from sentinel.scanners.osv import (
    DATABASE_FALLBACK_REASON,
    MISSING_ID_REASON,
    NO_CONFIG_REASON,
    NO_SCORE_SENTENCE,
    NOFOLLOW_REASON,
    NON_JSON_REASON,
    NOT_FOUND_REASON,
    REACHABILITY_NOTE,
    TOML_REASON,
    VERSION_FAILED_REASON,
    OsvScanner,
)

_CANARY = "CANARY-OSV-TOML-SECRET"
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
_HELP_READY = """Usage: osv-scanner scan source

  --config file  set/override config file
  --format value  set the output format
"""
_HELP_NO_CONFIG = """Usage: osv-scanner scan source

  --format value  the docs mention --config here
"""
_HELP_NOFOLLOW = """Usage: osv-scanner scan source

  --config file  set/override config file
  --link-token  symlinks are not followed
"""
_DB_LINE = (
    "Error during extraction: (extracting as vulnmatch/osvlocal) "
    "could not load db for Alpine ecosystem: unable to fetch OSV database: "
    "no offline version of the OSV database is available"
)
_LOCK_LINE = (
    "Error during extraction: (extracting as php/composerlock) "
    "could not extract: invalid character ',' looking for beginning of object key string"
)
_PLUGIN_LINE = (
    "Error during extraction: (extracting as vulnmatch/osvdev) "
    "dial tcp 127.0.0.1:443: connection refused"
)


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


def _run(ctx: ScanContext, scanner: OsvScanner | None = None):
    return run_scan(
        ctx,
        (scanner or OsvScanner(),),
        dynamic=UnavailableDynamicRuntime(),
        store=None,
    )


def _install_fake(
    tmp_path: Path,
    *,
    help_text: str,
    stdout: bytes = b'{"results": []}\n',
    stderr: bytes = b"",
    code: int = 0,
    version_code: int = 0,
) -> Path:
    folder = tmp_path / "fake-bin"
    folder.mkdir()
    script = folder / "osv-scanner"
    script.write_text(_SCRIPT, encoding="utf-8")
    script.chmod(0o755)
    (folder / "help.txt").write_text(help_text, encoding="utf-8")
    (folder / "stdout.bin").write_bytes(stdout)
    (folder / "stderr.bin").write_bytes(stderr)
    (folder / "code.txt").write_text(f"{code}\n", encoding="utf-8")
    (folder / "version_code.txt").write_text(f"{version_code}\n", encoding="utf-8")
    (folder / "version.txt").write_text("osv-scanner 2.7.1\n", encoding="utf-8")
    return script


def _use_fake(monkeypatch: pytest.MonkeyPatch, script: Path) -> None:
    monkeypatch.setattr(
        "sentinel.scanners.osv.shutil.which",
        lambda name: str(script) if name == "osv-scanner" else None,
    )


def _invocations(script: Path) -> list[dict[str, object]]:
    log = script.parent / "invocations.jsonl"
    if not log.is_file():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


def _scan_rows(script: Path) -> list[dict[str, object]]:
    return [row for row in _invocations(script) if "--format" in row["argv"]]


def _vuln(
    ident: str,
    *,
    summary: str | None = "Named by the advisory",
    database_severity: str | None = None,
    severity: list[dict[str, object]] | None = None,
    references: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    body: dict[str, object] = {"id": ident, "summary": summary}
    if database_severity is not None:
        body["database_specific"] = {"severity": database_severity}
    if severity is not None:
        body["severity"] = severity
    if references is not None:
        body["references"] = references
    return body


def _document(results: list[object]) -> bytes:
    return json.dumps({"results": results}).encode()


def _one_result(path: str, packages: list[dict[str, object]]) -> dict[str, object]:
    return {"source": {"path": path, "type": "lockfile"}, "packages": packages}


def _lock_package(
    *,
    groups: list[dict[str, object]] | None,
    vulns: list[dict[str, object]],
    name: str = "left-pad",
    version: str = "1.0.0",
    ecosystem: str = "npm",
) -> dict[str, object]:
    body: dict[str, object] = {
        "package": {"name": name, "version": version, "ecosystem": ecosystem},
        "vulnerabilities": vulns,
    }
    if groups is not None:
        body["groups"] = groups
    return body


def test_missing_binary_skips_without_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sentinel.scanners.osv.shutil.which", lambda _name: None)
    report = _run(_context(tmp_path))
    assert report.findings == []
    assert report.scanners.executed == []
    assert [(item.name, item.reason, item.failed) for item in report.scanners.skipped] == [
        ("osv", NOT_FOUND_REASON, False)
    ]


def test_version_failure_is_a_failed_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _install_fake(tmp_path, help_text=_HELP_READY, version_code=1)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    assert report.findings == []
    assert report.scanners.executed == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (VERSION_FAILED_REASON, True)
    ]
    assert _scan_rows(script) == []


def test_nonzero_exit_with_json_keeps_the_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [
                    _lock_package(
                        groups=[{"ids": ["GHSA-1111-2222-3333"], "max_severity": "9.8"}],
                        vulns=[_vuln("GHSA-1111-2222-3333", summary="Kept despite exit 1")],
                    )
                ],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload, code=1)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert [item.evidence.rule_id for item in report.findings] == ["GHSA-1111-2222-3333"]
    assert report.scanners.skipped == []
    assert report.scanners.executed[0].status == "executed"
    assert report.scanners.executed[0].tool_version == "osv-scanner 2.7.1"


def test_non_json_is_a_failed_skip_with_zero_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=b"not-json", code=2)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    assert report.findings == []
    assert report.scanners.executed[0].finding_count == 0
    assert [(item.name, item.reason, item.failed) for item in report.scanners.skipped] == [
        ("osv", NON_JSON_REASON, True)
    ]


def test_groups_keep_one_finding_and_ignore_aliases_and_vectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    lock = root / "package-lock.json"
    lock.write_text("{}\n", encoding="utf-8")
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    payload = _document(
        [
            _one_result(
                str(lock),
                [
                    _lock_package(
                        groups=[
                            {
                                "ids": ["GHSA-zzzz-yyyy-xxxx", "GO-2024-0001", "CVE-2024-1234"],
                                "aliases": ["CVE-1999-0001"],
                                "max_severity": "9.8",
                            },
                            {"ids": ["CVE-2021-9999"], "max_severity": "0.0"},
                        ],
                        vulns=[
                            _vuln(
                                "GHSA-zzzz-yyyy-xxxx",
                                summary="Prototype issue",
                                database_severity="HIGH",
                                severity=[
                                    {"type": "Ubuntu", "score": "low"},
                                    {"type": "CVSS_V3", "score": vector},
                                ],
                                references=[
                                    {"type": "ADVISORY", "url": "https://example.com/ghsa"},
                                    {"type": "WEB", "url": "http://example.com/no"},
                                ],
                            ),
                            _vuln(
                                "CVE-2021-9999",
                                summary="Ubuntu low",
                                severity=[{"type": "Ubuntu", "score": "low"}],
                            ),
                            _vuln("OSV-UNUSED", summary="not in a group"),
                        ],
                    )
                ],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload, code=1)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    by_rule = {item.evidence.rule_id: item for item in report.findings}
    assert list(by_rule) == ["GHSA-zzzz-yyyy-xxxx", "CVE-2021-9999"]
    first = by_rule["GHSA-zzzz-yyyy-xxxx"]
    assert first.title == "GHSA-zzzz-yyyy-xxxx"
    assert first.cve == "CVE-2024-1234"
    assert first.cwe is None
    assert first.kind == FindingKind.CONFIRMED
    assert first.severity == Severity.HIGH
    assert first.confidence == Confidence.MEDIUM
    assert first.location.path == "package-lock.json"
    assert first.location.line is None
    assert first.location.end_line is None
    assert first.evidence.summary == "npm left-pad@1.0.0; GO-2024-0001, CVE-2024-1234"
    assert "CVE-1999-0001" not in first.evidence.summary
    assert first.evidence.snippet is None
    assert first.evidence.scanner == "osv"
    assert first.evidence.scanner_version == __version__
    assert first.evidence.rule_pack_version is None
    assert first.scanner == "osv"
    assert first.scanner_version == __version__
    assert first.explanation == "Prototype issue"
    assert NO_SCORE_SENTENCE not in first.explanation
    assert first.false_positive_notes == REACHABILITY_NOTE
    assert first.references == ["https://example.com/ghsa"]
    assert first.remediation.what_is_wrong == "Prototype issue"
    assert first.remediation.why_dangerous == PATTERN_DISCLAIMER
    assert first.component_id == "."
    second = by_rule["CVE-2021-9999"]
    assert second.cve == "CVE-2021-9999"
    assert second.severity == Severity.LOW
    assert second.confidence == Confidence.MEDIUM
    assert second.evidence.summary == "npm left-pad@1.0.0"
    assert second.location.line is None
    assert "OSV-UNUSED" not in report.model_dump_json()
    assert report.scanners.executed[0].rule_pack_version is None


def test_missing_groups_emit_one_finding_per_vulnerability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "composer.lock").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "composer.lock",
                [
                    _lock_package(
                        groups=[],
                        name="demo/lib",
                        version="2.0.0",
                        ecosystem="Packagist",
                        vulns=[
                            _vuln("OSV-2", summary="No group"),
                            _vuln("CVE-2019-1000", summary=None),
                        ],
                    )
                ],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    by_rule = {item.evidence.rule_id: item for item in report.findings}
    assert set(by_rule) == {"OSV-2", "CVE-2019-1000"}
    assert by_rule["OSV-2"].cve is None
    assert by_rule["OSV-2"].severity == Severity.MEDIUM
    assert by_rule["OSV-2"].confidence == Confidence.LOW
    assert by_rule["OSV-2"].explanation == f"No group {NO_SCORE_SENTENCE}"
    assert by_rule["CVE-2019-1000"].cve == "CVE-2019-1000"
    assert by_rule["CVE-2019-1000"].explanation == (
        f"Package Packagist demo/lib@2.0.0 is named by CVE-2019-1000. {NO_SCORE_SENTENCE}"
    )


def test_a_nonempty_group_without_ids_does_not_also_emit_vulnerabilities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [_lock_package(groups=[{}], vulns=[_vuln("OSV-ONLY")])],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings == []
    assert MISSING_ID_REASON in report.limitations


def test_unrecognized_labels_and_vectors_use_the_no_score_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [
                    _lock_package(
                        groups=[{"ids": ["OSV-MOD"], "max_severity": "9.8"}],
                        vulns=[
                            _vuln(
                                "OSV-MOD",
                                summary="Moderate only",
                                database_severity="MODERATE",
                                severity=[
                                    {"type": "ubuntu", "score": "high"},
                                    {"type": "CVSS_V3", "score": vector},
                                    {"type": "Ubuntu", "score": "negligible"},
                                ],
                            )
                        ],
                    )
                ],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    item = report.findings[0]
    assert item.severity == Severity.MEDIUM
    assert item.confidence == Confidence.LOW
    assert item.explanation == f"Moderate only {NO_SCORE_SENTENCE}"
    assert "9.8" not in item.explanation


def test_moderate_falls_through_to_an_ubuntu_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [
                    _lock_package(
                        groups=[{"ids": ["OSV-UBU"]}],
                        vulns=[
                            _vuln(
                                "OSV-UBU",
                                summary="Ubuntu high",
                                database_severity="MODERATE",
                                severity=[{"type": "Ubuntu", "score": "high"}],
                            )
                        ],
                    )
                ],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    item = report.findings[0]
    assert item.severity == Severity.HIGH
    assert item.confidence == Confidence.MEDIUM
    assert NO_SCORE_SENTENCE not in item.explanation


def test_override_file_is_only_the_sentinel_comment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    (root / "osv-scanner.toml").write_text(
        f'IgnoredVulns = ["{_CANARY}"]\nPackageOverrides = []\n',
        encoding="utf-8",
    )
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [_lock_package(groups=[{"ids": ["OSV-1"]}], vulns=[_vuln("OSV-1")])],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload)
    _use_fake(monkeypatch, script)
    monkeypatch.setenv("OSV_SENTINEL_SECRET", "should-not-leak")
    monkeypatch.setenv("LANG", "C")
    report = _run(_context(tmp_path, target=root))
    assert report.findings
    override = tmp_path / "work" / "osv-scanner.toml"
    assert override.read_text(encoding="utf-8") == (
        "# sentinel-owned override; no IgnoredVulns and no PackageOverrides\n"
    )
    assert _CANARY not in override.read_text(encoding="utf-8")
    assert _CANARY not in report.model_dump_json()
    row = _scan_rows(script)[0]
    assert row["cwd"] == str(tmp_path / "work")
    env = row["env"]
    assert isinstance(env, dict)
    assert env["HOME"] == str(tmp_path / "work")
    assert env.get("LANG") == "C"
    assert "OSV_SENTINEL_SECRET" not in env
    argv = row["argv"]
    assert argv == [
        "scan",
        "source",
        "-r",
        str(root),
        "--format",
        "json",
        "--config",
        str(override),
    ]


def test_offline_mode_uses_full_offline_and_only_the_explicit_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = tmp_path / "operator-db"
    cache.mkdir()
    script = _install_fake(
        tmp_path, help_text=_HELP_READY + "  --offline  disable network features\n",
        stdout=b'{"results":[]}\n',
    )
    _use_fake(monkeypatch, script)
    monkeypatch.setenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "untrusted-environment")
    ctx = _context(tmp_path)
    ctx = replace(ctx, config=replace(ctx.config, osv_offline_db=cache))
    report = _run(ctx)
    row, = _scan_rows(script)
    assert "--offline" in row["argv"]
    assert "--offline-vulnerabilities" not in row["argv"]
    assert "--download-offline-databases" not in row["argv"]
    assert row["env"]["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str(cache)
    assert "osv-scanner used the operator's local database; results depend on its freshness" in (
        report.limitations
    )
    assert report.scanners.executed[0].status == "executed"


def test_offline_mode_does_not_fall_back_to_online_when_flag_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = tmp_path / "operator-db"
    cache.mkdir()
    script = _install_fake(
        tmp_path, help_text=_HELP_READY + "  --offline-vulnerabilities  local lookups only\n",
    )
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path)
    ctx = replace(ctx, config=replace(ctx.config, osv_offline_db=cache))
    report = _run(ctx)
    assert report.scanners.executed == []
    assert _scan_rows(script) == []
    skip, = report.scanners.skipped
    assert skip.failed is False
    assert "does not support full --offline mode" in skip.reason


def test_help_without_config_token_skips_when_toml_is_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "osv-scanner.toml").write_text(f"{_CANARY}\n", encoding="utf-8")
    script = _install_fake(tmp_path, help_text=_HELP_NO_CONFIG, stdout=b'{"results":[]}\n')
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings == []
    assert report.scanners.executed == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (TOML_REASON, False)
    ]
    assert _scan_rows(script) == []
    assert not (tmp_path / "work" / "osv-scanner.toml").exists()
    assert _CANARY not in report.model_dump_json()


def test_help_without_config_token_skips_when_toml_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_HELP_NO_CONFIG)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    assert report.scanners.executed == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NO_CONFIG_REASON, False)
    ]
    assert _scan_rows(script) == []
    assert not (tmp_path / "work" / "osv-scanner.toml").exists()


def test_outside_symlink_without_nofollow_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path.parent / f"sentinel-outside-{uuid.uuid4().hex}"
    outside.write_text(f"{_CANARY}\n", encoding="utf-8")
    script = _install_fake(tmp_path, help_text=_HELP_READY)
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
    outside.write_text(f"{_CANARY}\n", encoding="utf-8")
    script = _install_fake(tmp_path, help_text=_HELP_NOFOLLOW, stdout=b'{"results": []}\n')
    _use_fake(monkeypatch, script)
    try:
        (root / "linked").symlink_to(outside)
        report = _run(_context(tmp_path, target=root))
    finally:
        outside.unlink(missing_ok=True)
    assert report.scanners.executed[0].status == "executed"
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert argv[-1] == "--link-token"
    assert "--config" in argv
    assert _CANARY not in report.model_dump_json()


def test_escaping_path_fails_the_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    kept = _lock_package(groups=[{"ids": ["OSV-KEEP"]}], vulns=[_vuln("OSV-KEEP")])
    escaped = _lock_package(groups=[{"ids": ["OSV-OUT"]}], vulns=[_vuln("OSV-OUT")])
    payload = _document(
        [
            _one_result("package-lock.json", [kept]),
            _one_result("../../etc/passwd", [escaped]),
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (OUTSIDE_TARGET_REASON, True)
    ]
    assert "dropped 1 tool paths outside target" in report.limitations
    assert "OSV-KEEP" not in report.model_dump_json()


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
                return b"osv-scanner 2.7.1\n", b""
            if "--help" in self.argv:
                return _HELP_READY.encode(), b""
            raise subprocess.TimeoutExpired(self.argv, timeout)

        def wait(self, timeout: int | None = None) -> int:
            del timeout
            self.returncode = -9
            return -9

        def kill(self) -> None:
            self.returncode = -9

    monkeypatch.setattr("sentinel.scanners.osv.subprocess.Popen", _Process)
    monkeypatch.setattr("sentinel.scanners.osv.shutil.which", lambda _name: "/usr/bin/osv-scanner")
    monkeypatch.setattr(
        "sentinel.scanners.osv.os.killpg",
        lambda pid, sig: killed.append((pid, sig)),
    )
    monkeypatch.setenv("OSV_SENTINEL_SECRET", "should-not-leak")
    report = _run(_context(tmp_path), OsvScanner())
    scan_calls = [item for item in calls if "--format" in item[0]]
    assert len(scan_calls) == 1
    argv, kwargs, timeout = scan_calls[0]
    assert timeout == 300
    assert kwargs["start_new_session"] is True
    assert kwargs["cwd"] == tmp_path / "work"
    env = kwargs["env"]
    assert isinstance(env, dict)
    assert env["HOME"] == str(tmp_path / "work")
    assert "OSV_SENTINEL_SECRET" not in env
    assert "--offline" not in argv
    assert "--offline-vulnerabilities" not in argv
    assert "--download-offline-databases" not in argv
    assert killed == [(424242, signal.SIGKILL)]
    assert report.findings == []
    assert report.scanners.skipped[0].reason == "timeout after 300s"
    assert report.scanners.skipped[0].failed is True
    assert "osv-scanner timed out" not in report.model_dump_json()


def test_database_stderr_drops_findings_even_when_json_is_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [_lock_package(groups=[{"ids": ["OSV-DB"]}], vulns=[_vuln("OSV-DB")])],
            )
        ]
    )
    script = _install_fake(
        tmp_path,
        help_text=_HELP_READY,
        stdout=payload,
        stderr=f"{_LOCK_LINE}\n{_DB_LINE}\n".encode(),
        code=0,
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings == []
    assert "OSV-DB" not in report.model_dump_json()
    assert report.scanners.executed[0].finding_count == 0
    assert [(item.name, item.reason, item.failed) for item in report.scanners.skipped] == [
        ("osv", _DB_LINE, True)
    ]
    assert _LOCK_LINE not in report.model_dump_json()


@pytest.mark.parametrize(
    "line",
    [
        "could not load db for Alpine ecosystem: unable to fetch OSV database: boom",
        "unable to fetch OSV database: could not read OSV database archive: boom",
        "could not retrieve OSV database archive: closed",
        "no offline version of the OSV database is available",
    ],
)
def test_explicit_database_phrases_are_failed_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, line: str
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [_lock_package(groups=[{"ids": ["OSV-PHRASE"]}], vulns=[_vuln("OSV-PHRASE")])],
            )
        ]
    )
    script = _install_fake(
        tmp_path,
        help_text=_HELP_READY,
        stdout=payload,
        stderr=f"{line}\n".encode(),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [(line, True)]


def test_lockfile_extraction_stderr_keeps_the_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "composer.lock").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "composer.lock",
                [_lock_package(groups=[{"ids": ["OSV-LOCK"]}], vulns=[_vuln("OSV-LOCK", summary="kept")])],
            )
        ]
    )
    script = _install_fake(
        tmp_path,
        help_text=_HELP_READY,
        stdout=payload,
        stderr=f"{_LOCK_LINE}\n".encode(),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert [item.evidence.rule_id for item in report.findings] == ["OSV-LOCK"]
    assert report.scanners.skipped == []
    assert _LOCK_LINE not in report.model_dump_json()


def test_plugin_name_and_dial_error_are_not_database_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [
                    _lock_package(
                        groups=[{"ids": ["OSV-NET"]}],
                        vulns=[_vuln("OSV-NET", summary="kept")],
                    )
                ],
            )
        ]
    )
    stderr = f"{_PLUGIN_LINE}\nextracting as vulnmatch/osvlocal\n".encode()
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload, stderr=stderr)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert [item.evidence.rule_id for item in report.findings] == ["OSV-NET"]
    assert report.scanners.skipped == []
    assert "connection refused" not in report.model_dump_json()
    assert DATABASE_FALLBACK_REASON not in report.model_dump_json()


def test_advisory_text_quoting_a_database_phrase_is_not_a_database_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
    payload = _document(
        [
            _one_result(
                "package-lock.json",
                [
                    _lock_package(
                        groups=[{"ids": ["OSV-QUOTE"]}],
                        vulns=[
                            _vuln(
                                "OSV-QUOTE",
                                summary="unable to fetch OSV database",
                                database_severity="low",
                            )
                        ],
                    )
                ],
            )
        ]
    )
    script = _install_fake(tmp_path, help_text=_HELP_READY, stdout=payload, stderr=b"")
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert [item.evidence.rule_id for item in report.findings] == ["OSV-QUOTE"]
    assert report.findings[0].explanation == "unable to fetch OSV database"
    assert report.scanners.skipped == []


def test_database_phrase_on_stderr_wins_over_non_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        help_text=_HELP_READY,
        stdout=b"not-json",
        stderr=b"could not read OSV database archive: truncated\n",
        code=2,
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    assert report.findings == []
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        ("could not read OSV database archive: truncated", True)
    ]
    assert NON_JSON_REASON not in report.model_dump_json()


def test_database_line_redacts_a_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    line = "password=hunter2 could not load db for Alpine ecosystem: unable to fetch OSV database"
    script = _install_fake(
        tmp_path,
        help_text=_HELP_READY,
        stdout=b'{"results": []}\n',
        stderr=f"{line}\n".encode(),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path))
    reason = report.scanners.skipped[0].reason
    assert report.scanners.skipped[0].failed is True
    assert "hunter2" not in reason
    assert "password=***" in reason
    assert "could not load db for " in reason


def test_adapter_source_cannot_choose_partial_offline_or_download_databases() -> None:
    source = Path(__file__).resolve().parents[1] / "src" / "sentinel" / "scanners" / "osv.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert "sentinel.history" not in imported
    assert "sentinel.history.store" not in imported
    text = source.read_text(encoding="utf-8")
    assert "--offline-vulnerabilities" not in text
    assert "--download-offline-databases" not in text
    assert "vulnmatch/osvdev" not in text
    assert "vulnmatch/osvlocal" not in text
