"""SQLite history. No network, no Docker, and no real home-directory database."""

from __future__ import annotations

import ast
import json
import os
import sqlite3
import stat
import subprocess
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from threading import Event, current_thread

import pytest
from typer.testing import CliRunner

from sentinel import cli
from sentinel.cli import app
from sentinel.config import (
    Authorization,
    ComponentOverride,
    DetectLimits,
    IgnoreRule,
    ScanConfig,
)
from sentinel.engine import BANDIT_DISABLED_REASON, run_scan
from sentinel.errors import ScanFailure, UsageError
from sentinel.history import store as history_store
from sentinel.history.store import (
    CURRENT_VERSION,
    REPORT_SCHEMA_VERSION,
    HistoryStore,
    default_history_path,
    open_history,
    preview_prune,
)
from sentinel.models import (
    ComponentKind,
    DynamicRequests,
    Evidence,
    ExecutedScanner,
    Finding,
    FindingKind,
    Framework,
    Location,
    Recommendation,
    ReportComponent,
    ScannerSection,
    ScanReport,
    Severity,
    SkippedScanner,
    Totals,
)
from sentinel.protocols import ScanContext, ScanMode
from sentinel.redact import redact_snippet
from sentinel.registry import builtin_scanners
from sentinel.sandbox.unavailable import UnavailableDynamicRuntime

runner = CliRunner()

_ROOT = Path(__file__).resolve().parents[1]
_STORE = _ROOT / "src" / "sentinel" / "history" / "store.py"
_FINGERPRINT_A = "ab" * 32
_FINGERPRINT_B = "cd" * 32
_CANARY = "canary-env-value-not-for-history"


def _config(**kwargs: object) -> ScanConfig:
    values: dict[str, object] = {
        "detect": DetectLimits(max_files=12, max_directories=7),
        "strict_tools": False,
        "fail_on": "high",
        "history": True,
        "semgrep_config": Path("/opt/sentinel/rules"),
        "component_overrides": (
            ComponentOverride(path="api", frameworks=(Framework.LARAVEL,), suppress=False),
        ),
        "ignores": (
            IgnoreRule(fingerprint=_FINGERPRINT_A, reason="password = hunter2"),
        ),
        "confirm_ambiguous_reads": False,
    }
    values.update(kwargs)
    return ScanConfig(**values)  # type: ignore[arg-type]


def _finding(
    *,
    fingerprint: str = _FINGERPRINT_A,
    severity: Severity = Severity.LOW,
    title: str = "A pattern matched",
) -> Finding:
    return Finding(
        id=str(uuid.uuid4()),
        fingerprint=fingerprint,
        title=title,
        severity=severity,
        confidence="high",
        kind=FindingKind.POTENTIAL,
        location=Location(path="api/main.go", line=4),
        explanation="The scanner reported this pattern.",
        evidence=Evidence(
            scanner="surface",
            scanner_version="0.0.1",
            summary="Pattern text without a secret.",
            rule_id="rule.one",
        ),
        remediation=Recommendation(
            what_is_wrong="A pattern matched in the tree.",
            why_dangerous="The match can still be a false positive.",
            where="api/main.go",
            recommended_fix="Review the match and remove it if it is real.",
            how_to_verify="Re-run the scan and confirm the rule is absent.",
        ),
        references=[],
        scanner="surface",
        scanner_version="0.0.1",
        false_positive_notes="A fixture match is still a match.",
        component_id=".",
    )


def _report(
    *findings: Finding,
    scan_id: str | None = None,
    skipped: list[SkippedScanner] | None = None,
    executed: list[ExecutedScanner] | None = None,
    strict_failure: bool = False,
    limitations: list[str] | None = None,
) -> ScanReport:
    now = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)
    rows = list(findings)
    counts = {item.value: 0 for item in Severity}
    for finding in rows:
        counts[finding.severity.value] += 1
    return ScanReport(
        sentinel_version="0.0.1",
        scan_id=scan_id or str(uuid.uuid4()),
        target="/work/tree",
        url=None,
        mode="static",
        started_at=now,
        finished_at=now,
        duration_ms=15,
        components=[
            ReportComponent(
                component_id=".",
                languages=[],
                frameworks=[],
                evidence=["go.mod"],
                kind=ComponentKind.REPOSITORY,
            )
        ],
        scanners=ScannerSection(
            executed=executed
            if executed is not None
            else [
                ExecutedScanner(
                    name="surface",
                    version="0.0.1",
                    tool_version="surface-tool",
                    duration_ms=10,
                    status="executed",
                    finding_count=len(rows),
                )
            ],
            skipped=skipped
            if skipped is not None
            else [SkippedScanner(name="semgrep", reason="no local semgrep config", failed=False)],
        ),
        dynamic_requests=DynamicRequests(),
        totals=Totals(**counts),
        strict_failure=strict_failure,
        limitations=["detection note"] if limitations is None else limitations,
        findings=rows,
        comparison=None,
    )


def _open(tmp_path: Path) -> HistoryStore:
    return open_history(tmp_path / "sentinel" / "history.db")


def _columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})")]


def _version0(path: Path, report: ScanReport) -> None:
    path.parent.mkdir(parents=True, mode=0o700)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE schema_migrations (
              version INTEGER PRIMARY KEY,
              applied_at TEXT NOT NULL
            );
            CREATE TABLE scans (
              scan_id TEXT PRIMARY KEY,
              schema_version TEXT NOT NULL,
              target TEXT NOT NULL,
              mode TEXT NOT NULL,
              started_at TEXT NOT NULL,
              finished_at TEXT,
              duration_ms INTEGER,
              sentinel_version TEXT NOT NULL,
              tool_versions_json TEXT NOT NULL,
              components_json TEXT NOT NULL,
              scanners_executed_json TEXT NOT NULL,
              scanners_skipped_json TEXT NOT NULL,
              limitations_json TEXT NOT NULL,
              config_json TEXT NOT NULL
            );
            CREATE TABLE findings (
              scan_id TEXT NOT NULL,
              fingerprint TEXT NOT NULL,
              severity TEXT NOT NULL,
              kind TEXT NOT NULL,
              finding_json TEXT NOT NULL,
              PRIMARY KEY (scan_id, fingerprint)
            );
            """
        )
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (0, ?)",
            ("2020-01-01T00:00:00+00:00",),
        )
        conn.execute(
            """
            INSERT INTO scans (
                scan_id, schema_version, target, mode, started_at, finished_at,
                duration_ms, sentinel_version, tool_versions_json, components_json,
                scanners_executed_json, scanners_skipped_json, limitations_json,
                config_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.scan_id,
                report.schema_version,
                report.target,
                report.mode,
                report.started_at.isoformat(),
                report.finished_at.isoformat(),
                report.duration_ms,
                report.sentinel_version,
                "[]",
                json.dumps([item.model_dump(mode="json") for item in report.components]),
                json.dumps(
                    [item.model_dump(mode="json") for item in report.scanners.executed]
                ),
                json.dumps([item.model_dump(mode="json") for item in report.scanners.skipped]),
                json.dumps(report.limitations),
                json.dumps({"strict_tools": False}),
            ),
        )
        for finding in report.findings:
            conn.execute(
                """
                INSERT INTO findings (
                    scan_id, fingerprint, severity, kind, finding_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    finding.fingerprint,
                    finding.severity.value,
                    finding.kind.value,
                    finding.model_dump_json(),
                ),
            )
        conn.commit()
    finally:
        conn.close()


def test_store_module_does_not_import_the_engine() -> None:
    tree = ast.parse(_STORE.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert "sentinel.engine" not in imported
    assert (_ROOT / "src" / "sentinel" / "history" / "compare.py").exists()


def test_schema_version_2_has_the_documented_columns(tmp_path: Path) -> None:
    store = _open(tmp_path)
    conn = store.connect()
    try:
        assert _columns(conn, "schema_migrations") == ["version", "applied_at"]
        assert _columns(conn, "scans") == [
            "scan_id",
            "schema_version",
            "target",
            "mode",
            "started_at",
            "finished_at",
            "duration_ms",
            "sentinel_version",
            "fingerprint_version",
            "tool_versions_json",
            "components_json",
            "scanners_executed_json",
            "scanners_skipped_json",
            "limitations_json",
            "config_json",
        ]
        assert _columns(conn, "findings") == [
            "scan_id",
            "fingerprint",
            "severity",
            "kind",
            "finding_json",
        ]
        indexes = {
            str(row[0])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
        }
        assert "idx_findings_fingerprint" in indexes
        assert "idx_findings_scan_severity" in indexes
        finding_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'findings'"
        ).fetchone()
        assert finding_sql is not None
        assert "ON DELETE CASCADE" in str(finding_sql[0])
        versions = conn.execute("SELECT version FROM schema_migrations").fetchall()
        assert [row[0] for row in versions] == [CURRENT_VERSION]
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    finally:
        conn.close()
    raw = sqlite3.connect(store.path)
    try:
        assert raw.execute("PRAGMA foreign_keys").fetchone()[0] == 0
        assert raw.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    finally:
        raw.close()
    assert not store.path.with_name(store.path.name + "-wal").exists()


def test_permissions_are_0700_for_the_sentinel_directory_only(tmp_path: Path) -> None:
    parent = tmp_path / "data"
    parent.mkdir(mode=0o755)
    sentinel = parent / "sentinel"
    sentinel.mkdir(mode=0o755)
    previous = os.umask(0)
    try:
        store = open_history(sentinel / "history.db")
    finally:
        os.umask(previous)
    assert stat.S_IMODE(parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(sentinel.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    os.chmod(store.path, 0o644)
    os.chmod(sentinel, 0o755)
    open_history(store.path)
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(sentinel.stat().st_mode) == 0o700
    assert stat.S_IMODE(parent.stat().st_mode) == 0o755


def test_default_path_uses_xdg_and_ignores_an_empty_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "xdg"
    home.mkdir(mode=0o755)
    monkeypatch.setenv("XDG_DATA_HOME", str(home))
    assert default_history_path() == home / "sentinel" / "history.db"
    store = open_history()
    assert store.path == home / "sentinel" / "history.db"
    assert stat.S_IMODE(home.stat().st_mode) == 0o755
    assert stat.S_IMODE(store.path.parent.stat().st_mode) == 0o700
    monkeypatch.setenv("XDG_DATA_HOME", "  ")
    assert default_history_path() == Path.home() / ".local" / "share" / "sentinel" / "history.db"
    monkeypatch.delenv("XDG_DATA_HOME")
    assert default_history_path() == Path.home() / ".local" / "share" / "sentinel" / "history.db"


def test_two_scans_round_trip_and_revalidate_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_HISTORY_CANARY", _CANARY)
    monkeypatch.setenv("SENTINEL_ACCOUNT_A", "Bearer super-secret-token")
    store = _open(tmp_path)
    config = _config()
    first = _report(
        _finding(severity=Severity.HIGH, title="Higher"),
        _finding(fingerprint=_FINGERPRINT_B, title="Lower"),
    )
    second = _report(_finding(title="Other scan"))
    store.save(first, config)
    store.save(second, config)
    loaded = store.load(first.scan_id)
    assert loaded.scan_id == first.scan_id
    assert [item.title for item in loaded.findings] == ["Higher", "Lower"]
    assert all(isinstance(item, Finding) for item in loaded.findings)
    assert loaded.findings[0].fingerprint == _FINGERPRINT_A
    assert loaded.components == first.components
    assert loaded.limitations == ["detection note"]
    assert loaded.totals == first.totals
    assert loaded.url is None
    assert loaded.comparison is None
    assert loaded.dynamic_requests == DynamicRequests()
    assert loaded.started_at == first.started_at
    assert loaded.finished_at == first.finished_at
    assert loaded.schema_version == REPORT_SCHEMA_VERSION
    assert store.load(second.scan_id).findings[0].title == "Other scan"
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT schema_version, tool_versions_json, config_json FROM scans WHERE scan_id = ?",
            (first.scan_id,),
        ).fetchone()
        assert row is not None
        assert row["schema_version"] == "1.0"
        assert json.loads(row["tool_versions_json"]) == [
            {"name": "surface", "tool_version": "surface-tool"}
        ]
        stored = json.loads(row["config_json"])
        reason = stored["ignores"][0]["reason"]
        assert reason == redact_snippet("password = hunter2", limit=500)
        assert "hunter2" not in reason
        assert stored["semgrep_config"] == "/opt/sentinel/rules"
        assert stored["history"] is True
        assert stored["fail_on"] == "high"
        assert stored["detect"] == {"max_directories": 7, "max_files": 12}
        assert stored["component_overrides"] == [
            {"frameworks": ["laravel"], "path": "api", "suppress": False}
        ]
        assert "attested" not in stored
        assert "Authorization" not in row["config_json"]
        blob = store.path.read_bytes()
        assert _CANARY.encode() not in blob
        assert b"super-secret-token" not in blob
        assert b"hunter2" not in blob
    finally:
        conn.close()


def test_history_save_masks_secret_text_from_a_direct_store_caller(tmp_path: Path) -> None:
    store = _open(tmp_path)
    finding = _finding()
    snippet = '{"api_token":"PRIVATE-REPORT-CANARY","label":"keep"}'
    finding = finding.model_copy(update={
        "evidence": finding.evidence.model_copy(update={"snippet": snippet}),
    })
    report = _report(finding)

    store.save(report, _config())

    saved = store.load(report.scan_id).findings[0]
    assert saved.fingerprint == finding.fingerprint
    assert saved.evidence.snippet == '{"api_token":"***","label":"keep"}'
    assert b"PRIVATE-REPORT-CANARY" not in store.path.read_bytes()


def test_duplicate_scan_id_and_corrupt_finding_are_refused(tmp_path: Path) -> None:
    store = _open(tmp_path)
    report = _report(_finding())
    store.save(report, _config())
    with pytest.raises(ScanFailure, match="scan_id already stored"):
        store.save(report, _config())
    conn = sqlite3.connect(store.path)
    try:
        conn.execute(
            "UPDATE findings SET finding_json = ? WHERE scan_id = ?",
            ("{", report.scan_id),
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ScanFailure, match="stored finding failed validation"):
        store.load(report.scan_id)


def test_unknown_scan_id_is_a_usage_error_without_creating_a_file(tmp_path: Path) -> None:
    missing = tmp_path / "sentinel" / "history.db"
    store = open_history(missing, create=False)
    with pytest.raises(UsageError, match="unknown scan_id: missing"):
        store.load("missing")
    assert not missing.exists()
    assert not missing.parent.exists()
    created = _open(tmp_path)
    with pytest.raises(UsageError, match="unknown scan_id: absent"):
        created.load("absent")


def test_foreign_keys_cascade_on_the_store_connection(tmp_path: Path) -> None:
    store = _open(tmp_path)
    report = _report(_finding())
    store.save(report, _config())
    conn = store.connect()
    try:
        conn.execute("DELETE FROM scans WHERE scan_id = ?", (report.scan_id,))
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()
        assert count is not None
        assert count[0] == 0
    finally:
        conn.close()


def test_strict_failure_is_recomputed_from_stored_rows(tmp_path: Path) -> None:
    store = _open(tmp_path)
    bandit = _report(
        skipped=[SkippedScanner(name="bandit", reason=BANDIT_DISABLED_REASON, failed=False)],
        strict_failure=True,
    )
    store.save(bandit, _config(strict_tools=True))
    assert store.load(bandit.scan_id).strict_failure is False
    other = _report(
        scan_id=str(uuid.uuid4()),
        skipped=[SkippedScanner(name="semgrep", reason="binary missing", failed=False)],
        strict_failure=False,
    )
    store.save(other, _config(strict_tools=True))
    assert store.load(other.scan_id).strict_failure is True
    failed = _report(
        scan_id=str(uuid.uuid4()),
        executed=[
            ExecutedScanner(
                name="surface",
                version="0.0.1",
                duration_ms=1,
                status="failed",
                finding_count=0,
                reason="tool reported a path outside the target",
            )
        ],
        skipped=[SkippedScanner(name="bandit", reason=BANDIT_DISABLED_REASON, failed=False)],
        strict_failure=False,
    )
    store.save(failed, _config(strict_tools=True))
    assert store.load(failed.scan_id).strict_failure is True
    quiet = _report(scan_id=str(uuid.uuid4()), strict_failure=True)
    store.save(quiet, _config(strict_tools=False))
    assert store.load(quiet.scan_id).strict_failure is False


def test_newer_migration_is_refused_and_a_leftover_next_file_is_not_applied(
    tmp_path: Path,
) -> None:
    path = tmp_path / "sentinel" / "history.db"
    path.parent.mkdir(mode=0o700)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (3, ?)",
            ("2026-01-01T00:00:00+00:00",),
        )
        conn.commit()
    finally:
        conn.close()
    original = path.read_bytes()
    mode = path.stat().st_mode
    leftover = path.with_name(path.name + ".next")
    leftover.write_bytes(b"do not apply this database")
    with pytest.raises(ScanFailure, match="migration version 3 is newer than this build"):
        open_history(path)
    assert path.read_bytes() == original
    assert path.stat().st_mode == mode
    assert not leftover.exists()


def test_version_0_migrates_by_copy_and_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sentinel" / "history.db"
    report = _report(_finding(title="Kept from version 0"))
    _version0(path, report)
    replaced: list[tuple[str, str]] = []
    real_replace = os.replace

    def spy(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        replaced.append((os.fspath(src), os.fspath(dst)))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy)
    store = open_history(path)
    assert replaced
    assert replaced[-1][0].endswith("history.db.next")
    assert replaced[-1][1].endswith("history.db")
    assert not store.next_path.exists()
    loaded = store.load(report.scan_id)
    assert loaded.findings[0].title == "Kept from version 0"
    conn = store.connect()
    try:
        versions = [row[0] for row in conn.execute("SELECT version FROM schema_migrations")]
        assert versions == [2]
        assert _columns(conn, "findings")[-1] == "finding_json"
    finally:
        conn.close()


@pytest.mark.parametrize("legacy", [False, True], ids=["new", "legacy"])
def test_concurrent_preparation_keeps_the_pending_copy_and_all_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy: bool,
) -> None:
    path = tmp_path / "sentinel" / "history.db"
    previous = _report(_finding(title="Keep existing scan"))
    if legacy:
        _version0(path, previous)
    first, second = (_report(_finding(title=title)) for title in ("First", "Second"))
    pending = path.with_suffix(".db.next")
    first_paused = Event()
    resume = Event()
    second_started = Event()
    sync = history_store._fsync_file

    def pause_before_replace(candidate: Path) -> None:
        if candidate == pending and not first_paused.is_set():
            first_paused.set()
            assert resume.wait(timeout=5), "test did not release the first preparation"
        sync(candidate)

    def open_and_save(report: ScanReport, started: Event | None = None) -> None:
        if started is not None:
            started.set()
        open_history(path).save(report, _config())

    monkeypatch.setattr(history_store, "_fsync_file", pause_before_replace)
    with ThreadPoolExecutor(max_workers=2) as pool:
        one = pool.submit(open_and_save, first)
        try:
            assert first_paused.wait(timeout=3)
            before = pending.read_bytes()
            two = pool.submit(open_and_save, second, second_started)
            assert second_started.wait(timeout=3)
            with pytest.raises(TimeoutError):
                two.result(timeout=0.25)
            assert pending.read_bytes() == before
        finally:
            resume.set()
        one.result(timeout=5)
        two.result(timeout=5)

    expected = {first.scan_id, second.scan_id}
    if legacy:
        expected.add(previous.scan_id)
    assert {row.scan_id for row in open_history(path).list_scans()} == expected
    assert not pending.exists()


def test_history_preparation_timeout_is_safe_across_processes(tmp_path: Path) -> None:
    path = tmp_path / "sentinel" / "history.db"
    report = _report(_finding())
    _version0(path, report)
    original = path.read_bytes()
    pending = path.with_suffix(".db.next")
    pending.write_bytes(b"pending recovery file")
    lock = sqlite3.connect(path.with_suffix(".db.prepare-lock"), isolation_level=None)
    script = """
from pathlib import Path
import sys
from sentinel.errors import ScanFailure
from sentinel.history import store
store._PREPARATION_TIMEOUT_S = 0.05
try:
    store.open_history(Path(sys.argv[1]))
except ScanFailure as exc:
    print(exc, file=sys.stderr)
    raise SystemExit(2)
"""
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    try:
        lock.execute("BEGIN IMMEDIATE")
        child = subprocess.run(
            [sys.executable, "-c", script, str(path)],
            capture_output=True, text=True, timeout=5, env=env, check=False,
        )
        assert child.returncode == 2
        assert child.stderr.strip() == "history preparation is busy; try again"
        assert pending.read_bytes() == b"pending recovery file"
        assert path.read_bytes() == original
    finally:
        lock.close()
    assert open_history(path).load(report.scan_id) == report
    assert not pending.exists()


def test_failed_replace_keeps_the_original_and_the_next_open_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sentinel" / "history.db"
    report = _report(_finding(title="Still on version 0"))
    _version0(path, report)
    original = path.read_bytes()

    def boom(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        del src, dst
        raise OSError("replace refused")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(ScanFailure, match="could not be replaced"):
        open_history(path)
    assert path.read_bytes() == original
    assert path.with_name(path.name + ".next").exists()
    monkeypatch.undo()
    path.with_name(path.name + ".next").write_bytes(b"garbage-next-file")
    store = open_history(path)
    assert not store.next_path.exists()
    assert store.load(report.scan_id).findings[0].title == "Still on version 0"
    conn = store.connect()
    try:
        assert [row[0] for row in conn.execute("SELECT version FROM schema_migrations")] == [2]
    finally:
        conn.close()


def test_a_leftover_next_file_on_a_current_database_is_deleted(tmp_path: Path) -> None:
    store = _open(tmp_path)
    report = _report(_finding(title="Original scan"))
    store.save(report, _config())
    store.next_path.write_bytes(b"not-the-database")
    reopened = open_history(store.path)
    assert not reopened.next_path.exists()
    assert reopened.load(report.scan_id).findings[0].title == "Original scan"


def test_run_scan_persists_before_it_returns(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "go.mod").write_text("module example.com/tree\n\ngo 1.22\n", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    store = open_history(tmp_path / "sentinel" / "history.db")
    context = ScanContext(
        scan_id=str(uuid.uuid4()),
        mode=ScanMode.STATIC,
        target=target,
        url=None,
        url_host=None,
        pinned_address=None,
        started_at=datetime.now(UTC),
        components=(),
        config=_config(
            history=True,
            semgrep_config=None,
            component_overrides=(),
            ignores=(),
        ),
        authorization=Authorization(attested=False),
        work_dir=work,
    )
    report = run_scan(
        context,
        builtin_scanners(),
        dynamic=UnavailableDynamicRuntime(),
        store=store,
        extra_limitations=("config note",),
    )
    loaded = store.load(report.scan_id)
    assert loaded.scan_id == report.scan_id
    assert loaded.findings == report.findings
    assert loaded.limitations[-1] == "config note"
    assert loaded.strict_failure is report.strict_failure
    assert loaded.totals == report.totals


def test_cli_history_report_formats_and_maintenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    monkeypatch.setenv("SENTINEL_HISTORY_CANARY", _CANARY)
    target = tmp_path / "tree"
    target.mkdir()
    (target / "wp-config.php").write_text("<?php\n", encoding="utf-8")
    (target / "sentinel.toml").write_text(
        'authorized = true\n\n[[components]]\npath = "."\nframeworks = ["laravel"]\n',
        encoding="utf-8",
    )
    scanned = runner.invoke(
        app,
        [
            "scan",
            "--history",
            "--format",
            "json",
            "--config",
            str(target / "sentinel.toml"),
            str(target),
        ],
    )
    assert scanned.exit_code == 0
    original = ScanReport.model_validate_json(scanned.stdout)
    scan_id = original.scan_id
    assert any(
        item.evidence.rule_id == "sentinel.surface.wp-config-in-tree" for item in original.findings
    )
    assert "in-repo sentinel.toml attempted to set authorized, components; ignored" in (
        original.limitations
    )
    assert _CANARY not in scanned.stdout
    db = (xdg / "sentinel" / "history.db").read_bytes()
    assert _CANARY.encode() not in db
    conn = sqlite3.connect(xdg / "sentinel" / "history.db")
    try:
        row = conn.execute("SELECT config_json FROM scans").fetchone()
    finally:
        conn.close()
    assert row is not None
    stored = json.loads(row[0])
    assert stored["history"] is True
    reported = runner.invoke(app, ["report", "--scan-id", scan_id, "--format", "json"])
    assert reported.exit_code == 0
    assert ScanReport.model_validate_json(reported.stdout) == original
    markdown = runner.invoke(app, ["report", "--scan-id", scan_id])
    assert markdown.exit_code == 0
    assert f"Scan: {scan_id}" in markdown.stdout
    output = tmp_path / "saved.md"
    written = runner.invoke(
        app,
        ["report", "--scan-id", scan_id, "--output", str(output)],
    )
    assert written.exit_code == 0
    assert written.stdout == ""
    assert scan_id in output.read_text(encoding="utf-8")
    compared = runner.invoke(app, ["report", "--scan-id", scan_id, "--compare", scan_id])
    assert compared.exit_code == 0
    assert "## Comparison" in compared.stdout
    html = runner.invoke(app, ["report", "--scan-id", scan_id, "--format", "html"])
    assert html.exit_code == 0
    assert html.stdout.startswith("<!DOCTYPE html>")
    assert scan_id in html.stdout
    listed = runner.invoke(app, ["history", "list"])
    assert listed.exit_code == 0
    assert scan_id in listed.stdout
    pruned = runner.invoke(app, ["history", "prune", "--older-than", "30"])
    assert pruned.exit_code == 0
    assert pruned.stdout == "Pruned 0 scan(s).\n"


def test_saved_report_rejects_an_output_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    store = open_history()
    scan = _report()
    store.save(scan, _config())
    result = runner.invoke(app, ["report", "--scan-id", scan.scan_id, "--output", str(tmp_path)])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "could not write report" in result.stderr
    assert "Traceback" not in result.stderr
    assert store.load(scan.scan_id) == scan



def test_history_list_does_not_migrate_or_remove_a_pending_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    path = tmp_path / "sentinel" / "history.db"
    report = _report(_finding())
    _version0(path, report)
    pending = path.with_suffix(".db.next")
    pending.write_bytes(b"keep pending migration copy")
    initial_bytes = path.read_bytes()
    initial_mode = stat.S_IMODE(path.stat().st_mode)

    result = runner.invoke(app, ["history", "list"])

    assert result.exit_code == 0, result.stderr
    assert report.scan_id in result.stdout
    assert pending.exists()
    assert pending.read_bytes() == b"keep pending migration copy"
    assert path.read_bytes() == initial_bytes
    assert stat.S_IMODE(path.stat().st_mode) == initial_mode
    assert not path.with_suffix(".db.prepare-lock").exists()


def test_history_list_json_and_limit_preserve_utc_order_and_do_not_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    store = open_history()
    tied = datetime(2026, 12, 20, 10, tzinfo=UTC)
    later = tied + timedelta(microseconds=1)
    target = "/products/پروژه\tline\n"
    first_id = "00000000-0000-4000-8000-000000000001"
    second_id = "00000000-0000-4000-8000-000000000002"
    newest_id = "00000000-0000-4000-8000-000000000003"
    # The raw ISO strings have a different order than the actual UTC instants.
    minus_three = timezone(-timedelta(hours=3))
    plus_three = timezone(timedelta(hours=3))
    for scan_id, stamp in (
        (second_id, tied.astimezone(plus_three)),
        (first_id, tied),
        (newest_id, later.astimezone(minus_three)),
    ):
        report = _report(_finding(), scan_id=scan_id).model_copy(update={
            "target": target, "started_at": stamp, "finished_at": stamp,
        })
        store.save(report, _config())
    original = store.path.read_bytes()

    result = runner.invoke(app, ["history", "list", "--format", "json", "--limit", "2"])
    assert result.exit_code == 0, result.stderr
    assert json.loads(result.stdout) == [
        {"scan_id": newest_id, "started_at": later.isoformat(), "target": target, "finding_count": 1},
        {"scan_id": first_id, "started_at": tied.isoformat(), "target": target, "finding_count": 1},
    ]

    tsv = runner.invoke(app, ["history", "list"])
    limited = runner.invoke(app, ["history", "list", "--limit", "2"])
    assert tsv.exit_code == limited.exit_code == 0
    assert len(tsv.stdout.splitlines()) == 4
    assert tsv.stdout.splitlines()[0] == "scan_id\tstarted_at\ttarget\tfinding_count"
    assert limited.stdout.splitlines() == tsv.stdout.splitlines()[:3]
    assert store.path.read_bytes() == original


@pytest.mark.parametrize(
    "flags,status,expected",
    [
        (["--format", "json"], 0, None),
        (["--limit", "0"], 1, "--limit"),
        (["--format", "other"], 1, "unknown history format"),
    ],
)
def test_history_list_options_do_not_create_a_missing_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    flags: list[str], status: int, expected: str | None,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    result = runner.invoke(app, ["history", "list", *flags])
    assert result.exit_code == status
    if expected is None:
        assert json.loads(result.stdout) == []
    else:
        assert expected in result.stderr
    assert not default_history_path().exists()


def test_history_prune_uses_absolute_cutoff_and_cascades(tmp_path: Path) -> None:
    store = HistoryStore(tmp_path / "sentinel" / "history.db")
    cutoff = datetime(2026, 11, 18, 12, tzinfo=UTC)
    offset = timezone(timedelta(hours=3))
    scans = [_report(_finding()) for _ in range(3)]
    values = [cutoff - timedelta(microseconds=1), cutoff, cutoff + timedelta(microseconds=1)]
    for scan, when in zip(scans, values, strict=True):
        stamp = when.astimezone(offset)
        store.save(scan.model_copy(update={"started_at": stamp, "finished_at": stamp}), _config())
    assert [row.scan_id for row in store.list_scans()] == [s.scan_id for s in reversed(scans)]
    assert [row.finding_count for row in store.list_scans()] == [1, 1, 1]
    assert store.prune(1, now=cutoff + timedelta(days=1)) == 1
    with pytest.raises(UsageError, match="unknown scan_id"):
        store.load(scans[0].scan_id)
    conn = store.connect()
    try:
        assert {
            row["scan_id"] for row in conn.execute("SELECT scan_id FROM findings")
        } == {scan.scan_id for scan in scans[1:]}
    finally:
        conn.close()


def test_loading_a_report_keeps_one_snapshot_while_prune_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _open(tmp_path)
    report = _report(_finding())
    store.save(report, _config())
    reader_between_queries = Event()
    allow_findings_query = Event()
    prune_has_selected_rows = Event()
    connect = store.connect
    stale = history_store._stale_ids

    class PausedReader:
        def __init__(self, connection: sqlite3.Connection) -> None:
            self.connection = connection

        def execute(self, query: str, params: tuple[str, ...] = ()) -> sqlite3.Cursor:
            if "SELECT fingerprint, severity" in query:
                reader_between_queries.set()
                assert allow_findings_query.wait(timeout=5)
            return self.connection.execute(query, params)

        def close(self) -> None:
            self.connection.close()

    def connect_for_test() -> sqlite3.Connection | PausedReader:
        connection = connect()
        if current_thread().name.startswith("history-reader"):
            return PausedReader(connection)
        return connection

    def stale_for_test(conn: sqlite3.Connection, cutoff: datetime) -> list[tuple[str]]:
        result = stale(conn, cutoff)
        prune_has_selected_rows.set()
        return result

    monkeypatch.setattr(store, "connect", connect_for_test)
    monkeypatch.setattr(history_store, "_stale_ids", stale_for_test)
    with (
        ThreadPoolExecutor(max_workers=1, thread_name_prefix="history-reader") as reader,
        ThreadPoolExecutor(max_workers=1) as writer,
    ):
        reading = reader.submit(store.load, report.scan_id)
        try:
            assert reader_between_queries.wait(timeout=3)
            pruning = writer.submit(store.prune, 1, now=report.started_at + timedelta(days=2))
            assert prune_has_selected_rows.wait(timeout=3)
            with pytest.raises(TimeoutError):
                pruning.result(timeout=0.25)
        finally:
            allow_findings_query.set()
        assert reading.result(timeout=5) == report
        assert pruning.result(timeout=5) == 1

    with pytest.raises(UsageError, match="unknown scan_id"):
        store.load(report.scan_id)


def test_prune_rolls_back_if_a_stored_timestamp_is_invalid(tmp_path: Path) -> None:
    store = HistoryStore(tmp_path / "sentinel" / "history.db")
    scans = [_report(_finding()) for _ in range(2)]
    for scan in scans:
        store.save(scan, _config())
    conn = store.connect()
    try:
        with conn:
            conn.execute(
                "UPDATE scans SET started_at = 'invalid' WHERE scan_id = ?", (scans[1].scan_id,)
            )
    finally:
        conn.close()
    with pytest.raises(ScanFailure, match="could not be pruned"):
        store.prune(1, now=scans[0].started_at + timedelta(days=2))
    assert store.load(scans[0].scan_id)


def test_prune_missing_history_does_not_create_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    result = runner.invoke(app, ["history", "prune", "--older-than", "30"])
    assert result.exit_code == 0
    assert result.stdout == "Pruned 0 scan(s).\n"
    assert not xdg.exists()


def test_prune_preview_preserves_database_and_matches_the_cutoff(tmp_path: Path) -> None:
    path = tmp_path / "sentinel" / "history.db"
    store = HistoryStore(path)
    old = _report(_finding())
    clock = old.started_at + timedelta(days=3)
    store.save(old, _config())
    existing = path.read_bytes()
    assert preview_prune(2, path=path, now=clock) == 1
    assert preview_prune(3, path=path, now=clock) == 0
    assert path.read_bytes() == existing
    assert store.load(old.scan_id) == old
    assert store.prune(2, now=clock) == 1


def test_prune_preview_cli_never_creates_missing_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    result = runner.invoke(app, ["history", "prune", "--older-than", "30", "--dry-run"])
    assert result.exit_code == 0
    assert result.stdout == "Would prune 0 scan(s).\n"
    assert not data.exists()


def test_cannot_write_report_over_its_own_history_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    store = open_history()
    scan = _report()
    store.save(scan, _config())
    existing = store.path.read_bytes()
    result = runner.invoke(
        app, ["report", "--scan-id", scan.scan_id, "--output", str(store.path)]
    )
    assert result.exit_code == 2
    assert "reserved history database" in result.stderr
    assert store.path.read_bytes() == existing


def test_history_off_does_not_create_a_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    target = tmp_path / "tree"
    target.mkdir()
    result = runner.invoke(app, ["scan", str(target)])
    assert result.exit_code == 0
    assert not xdg.exists()


def test_missing_html_dependency_does_not_create_a_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    target = tmp_path / "tree"
    target.mkdir()
    original_import = __import__

    def without_jinja(name: str, *args: object, **kwargs: object):
        if name == "jinja2":
            raise ImportError("jinja2 unavailable")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", without_jinja)
    result = runner.invoke(app, ["scan", "--history", "--format", "html", str(target)])
    assert result.exit_code == 1
    assert "install sentinel[html]" in result.stderr
    assert not xdg.exists()


def test_history_write_failure_exits_2_without_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    target = tmp_path / "tree"
    target.mkdir()

    def boom(self: HistoryStore, report: ScanReport, config: ScanConfig) -> None:
        del self, report, config
        raise ScanFailure("history database could not be written")

    monkeypatch.setattr(HistoryStore, "save", boom)
    failed = runner.invoke(app, ["scan", "--history", str(target)])
    assert failed.exit_code == 2
    assert failed.stdout == ""
    assert "history database could not be written" in failed.stderr


def test_a_newer_database_exits_2_before_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    target = tmp_path / "tree"
    target.mkdir()
    (target / "wp-config.php").write_text("<?php\n", encoding="utf-8")
    path = xdg / "sentinel" / "history.db"
    path.parent.mkdir(parents=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (3, ?)",
            ("2026-01-01T00:00:00+00:00",),
        )
        conn.commit()
    finally:
        conn.close()
    newer = runner.invoke(app, ["scan", "--history", str(target)])
    assert newer.exit_code == 2
    assert newer.stdout == ""
    assert "migration version 3 is newer than this build" in newer.stderr
    assert "wp-config" not in newer.stdout


def test_version_1_migrates_with_backfill_and_preserves_finding_json(tmp_path: Path) -> None:
    path = tmp_path / "sentinel" / "history.db"
    reports = [_report(_finding(fingerprint=pair * 32)) for pair in ("ab", "cd")]
    _version0(path, reports[0])
    conn = sqlite3.connect(path)
    try:
        conn.execute("UPDATE schema_migrations SET version = 1")
        # A second scan proves that migration copies all historical rows.
        conn.execute(
            "INSERT INTO scans SELECT ?, schema_version, target, mode, started_at, "
            "finished_at, duration_ms, sentinel_version, tool_versions_json, "
            "components_json, scanners_executed_json, scanners_skipped_json, "
            "limitations_json, config_json FROM scans WHERE scan_id = ?",
            (reports[1].scan_id, reports[0].scan_id),
        )
        conn.execute(
            "INSERT INTO findings VALUES (?, ?, ?, ?, ?)",
            (
                reports[1].scan_id, reports[1].findings[0].fingerprint,
                reports[1].findings[0].severity.value, reports[1].findings[0].kind.value,
                reports[1].findings[0].model_dump_json(),
            ),
        )
        before = conn.execute("SELECT finding_json FROM findings ORDER BY scan_id").fetchall()
        conn.commit()
    finally:
        conn.close()
    store = open_history(path)
    assert not store.next_path.exists()
    conn = store.connect()
    try:
        assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 2
        assert [row[0] for row in conn.execute("SELECT fingerprint_version FROM scans")] == [
            "v1", "v1"
        ]
        assert [tuple(row) for row in conn.execute(
            "SELECT finding_json FROM findings ORDER BY scan_id"
        )] == before
    finally:
        conn.close()
    assert [store.load(row.scan_id).findings[0].fingerprint for row in reports] == [
        row.findings[0].fingerprint for row in reports
    ]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_scan_version_is_stored_and_overrides_finding_json(tmp_path: Path) -> None:
    store = _open(tmp_path)
    finding = _finding()
    report = _report(finding).model_copy(update={"fingerprint_version": "v2"})
    store.save(report, _config())
    loaded = store.load(report.scan_id)
    assert loaded.fingerprint_version == "v2"
    assert loaded.findings[0].fingerprint_version == "v2"
    conn = store.connect()
    try:
        raw = conn.execute("SELECT finding_json FROM findings").fetchone()[0]
        assert json.loads(raw)["fingerprint_version"] == "v1"
        conn.execute("UPDATE scans SET fingerprint_version = 'bad'")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ScanFailure, match="stored finding failed validation"):
        store.load(report.scan_id)


def test_cli_compare_json_markdown_and_missing_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    target = tmp_path / "tree"
    target.mkdir()
    (target / "wp-config.php").write_text("<?php\n", encoding="utf-8")
    first = runner.invoke(app, ["scan", "--history", "--format", "json", str(target)])
    assert first.exit_code == 0
    baseline_id = ScanReport.model_validate_json(first.stdout).scan_id
    output = tmp_path / "comparison.json"
    scanned = runner.invoke(
        app, ["scan", "--compare", baseline_id, "--format", "json", "--output", str(output), str(target)]
    )
    assert scanned.exit_code == 0
    assert scanned.stdout == ""
    current = ScanReport.model_validate_json(output.read_text(encoding="utf-8"))
    assert current.comparison is not None
    assert current.comparison.baseline_scan_id == baseline_id
    assert any("10-line buckets" in note for note in current.limitations)
    shown = runner.invoke(
        app, ["report", "--scan-id", baseline_id, "--compare", baseline_id]
    )
    assert shown.exit_code == 0
    assert "## Comparison" in shown.stdout
    assert "10-line buckets" in shown.stdout
    missing = runner.invoke(app, ["scan", "--compare", "absent", str(target)])
    assert missing.exit_code == 1
    assert "unknown scan_id: absent" in missing.stderr


@pytest.mark.parametrize("save_history", [False, True])
@pytest.mark.parametrize("existing_history", [False, True])
def test_missing_compare_id_stops_before_running_or_saving_a_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, save_history: bool,
    existing_history: bool,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    path = default_history_path()
    before = None
    if existing_history:
        open_history().save(_report(_finding()), _config())
        before = path.read_bytes()

    target = tmp_path / "tree"
    target.mkdir()
    output = tmp_path / "comparison.html"
    output.write_text("existing report", encoding="utf-8")
    scanned = False
    original = cli.run_scan

    def track(*args, **kwargs):
        nonlocal scanned
        scanned = True
        return original(*args, **kwargs)

    monkeypatch.setattr(cli, "run_scan", track)
    flags = ["--history"] if save_history else []
    result = runner.invoke(
        app, ["scan", "--compare", "missing", "--format", "html", "--output",
              str(output), *flags, str(target)]
    )
    assert result.exit_code == 1
    assert "unknown scan_id: missing" in result.stderr
    assert not scanned
    assert (path.read_bytes() if path.exists() else None) == before
    assert output.read_text(encoding="utf-8") == "existing report"


def test_scan_compare_keeps_the_validated_baseline_if_history_is_pruned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    target = tmp_path / "tree"
    target.mkdir()
    baseline = _report(_finding())
    store = open_history()
    store.save(baseline, _config())

    def prune_then_scan(*args, **kwargs):
        assert store.prune(1, now=baseline.started_at + timedelta(days=2)) == 1
        return run_scan(*args, **kwargs)

    monkeypatch.setattr(cli, "run_scan", prune_then_scan)
    result = runner.invoke(app, [
        "scan", "--history", "--compare", baseline.scan_id, "--format", "json", str(target),
    ])
    assert result.exit_code == 0, result.stderr
    report = ScanReport.model_validate_json(result.stdout)
    assert report.comparison is not None
    assert report.comparison.baseline_scan_id == baseline.scan_id
    assert report.comparison.resolved == [baseline.findings[0].fingerprint]
    assert store.load(report.scan_id).scan_id == report.scan_id
    with pytest.raises(UsageError, match="unknown scan_id"):
        store.load(baseline.scan_id)


def test_cli_compare_formats_threshold_and_history_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    target = tmp_path / "tree"
    target.mkdir()
    (target / "wp-config.php").write_text("<?php\n", encoding="utf-8")
    first = runner.invoke(app, ["scan", "--history", "--format", "json", str(target)])
    assert first.exit_code == 0
    baseline_id = ScanReport.model_validate_json(first.stdout).scan_id
    scan_markdown = runner.invoke(app, ["scan", "--compare", baseline_id, str(target)])
    assert scan_markdown.exit_code == 0
    assert "## Comparison" in scan_markdown.stdout
    assert "10-line buckets" in scan_markdown.stdout
    threshold = runner.invoke(
        app, ["scan", "--compare", baseline_id, "--fail-on", "low", str(target)]
    )
    assert threshold.exit_code == 3
    output = tmp_path / "reported.json"
    reported = runner.invoke(
        app,
        ["report", "--scan-id", baseline_id, "--compare", baseline_id,
         "--format", "json", "--output", str(output)],
    )
    assert reported.exit_code == 0
    assert reported.stdout == ""
    assert json.loads(output.read_text(encoding="utf-8"))["comparison"]["persisting"]
    missing = runner.invoke(
        app, ["report", "--scan-id", baseline_id, "--compare", "absent"]
    )
    assert missing.exit_code == 1
    path = tmp_path / "xdg" / "sentinel" / "history.db"
    conn = sqlite3.connect(path)
    try:
        conn.execute("UPDATE findings SET severity = 'bogus'")
        conn.commit()
    finally:
        conn.close()
    corrupt = runner.invoke(
        app, ["report", "--scan-id", baseline_id, "--compare", baseline_id]
    )
    assert corrupt.exit_code == 2
    assert "stored finding failed validation" in corrupt.stderr


def test_cli_compare_read_failure_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "tree"
    target.mkdir()

    def unreadable(self: HistoryStore, scan_id: str) -> ScanReport:
        del self, scan_id
        raise ScanFailure("history database cannot be read")

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))

    def must_not_scan(*_args, **_kwargs):
        pytest.fail("scan ran before verifying that the baseline could be read")

    monkeypatch.setattr(cli, "run_scan", must_not_scan)
    monkeypatch.setattr(HistoryStore, "load", unreadable)
    result = runner.invoke(app, ["scan", "--compare", "baseline", "--history", str(target)])
    assert result.exit_code == 2
    assert "history database cannot be read" in result.stderr
    assert not default_history_path().exists()


@pytest.mark.parametrize("format_id", ["json", "markdown", "html"])
def test_incomplete_saved_scan_does_not_report_a_baseline_finding_as_resolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, format_id: str,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    baseline = _report(_finding())
    executed = baseline.scanners.executed[0].model_copy(
        update={"status": "failed", "finding_count": 0}
    )
    incomplete = _report(executed=[executed])
    store = open_history()
    store.save(baseline, _config())
    store.save(incomplete, _config())
    result = runner.invoke(app, [
        "report", "--scan-id", incomplete.scan_id, "--compare", baseline.scan_id,
        "--format", format_id,
    ])
    assert result.exit_code == 0, result.stderr
    assert "not classified as resolved" in result.stdout
    if format_id == "json":
        comparison = ScanReport.model_validate_json(result.stdout).comparison
        assert comparison is not None
        assert comparison.resolved == comparison.resolved_findings == []
    elif format_id == "html":
        assert '<section id="comparison">' in result.stdout
        assert "Resolved (0)" in result.stdout
        assert "Resolved finding details" not in result.stdout
    else:
        assert "### Resolved finding" not in result.stdout
