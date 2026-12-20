"""Bandit adapter tests. A fake executable stands in for the real binary."""

from __future__ import annotations

import ast
import json
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sentinel import __version__
from sentinel.config import Authorization, DetectLimits, ScanConfig
from sentinel.engine import BANDIT_DISABLED_REASON, OUTSIDE_TARGET_REASON, run_scan
from sentinel.errors import ScannerError
from sentinel.models import Component, ComponentKind, Confidence, FindingKind, Language, Severity
from sentinel.protocols import ComponentScanTarget, ScanContext, ScanMode
from sentinel.recommendations import PATTERN_DISCLAIMER
from sentinel.sandbox.unavailable import UnavailableDynamicRuntime
from sentinel.scanners.bandit import (
    BACKSLASH_PATH_REASON,
    CONFIDENCE_REASON,
    CONFIG_REASON,
    EMPTY_PATH_REASON,
    EMPTY_REMEDIATION_REASON,
    INVALID_RESULT_REASON,
    LONG_PATH_REASON,
    MISSING_ID_REASON,
    MISSING_PATH_REASON,
    NOFOLLOW_REASON,
    NON_JSON_REASON,
    NOT_FOUND_REASON,
    NUL_PATH_REASON,
    SEVERITY_REASON,
    VERSION_FAILED_REASON,
    BanditScanner,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "bandit" / ".bandit"
_SOURCE = Path(__file__).resolve().parents[1] / "src" / "sentinel" / "scanners" / "bandit.py"
_INI_TEXT = "# sentinel-owned empty bandit config\n# no output, no exclude, no tests\n"
_CANARY = "CANARY-BANDIT-OUTSIDE"
_HELP_READY = """\
usage: bandit [-h] [-r] [--ini INI_PATH] [--exit-zero] [--version]

options:
  --ini INI_PATH        path to a .bandit file that supplies command line
                        arguments
  --exit-zero           exit with 0, even with results found
"""
_HELP_NO_EXIT = """\
options:
  --ini INI_PATH        path to a .bandit file that supplies command line
                        arguments
"""
_HELP_NO_INI = """\
options:
  --exit-zero           exit with 0, even with results found
"""
_HELP_NOFOLLOW = _HELP_READY + (
    "  --sentinel-nofollow   symlinks are not followed\n"
)
_SCRIPT = """#!/usr/bin/env python3
import json
import os
import sys
import time
from pathlib import Path

here = Path(__file__).resolve().parent
args = sys.argv[1:]
row = {"argv": args, "cwd": os.getcwd(), "env": dict(os.environ)}
with (here / "invocations.jsonl").open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(row) + "\\n")
if args == ["--version"]:
    if (here / "version-sleep.txt").is_file():
        time.sleep(int((here / "version-sleep.txt").read_text(encoding="utf-8")))
    sys.stdout.write((here / "version.txt").read_text(encoding="utf-8"))
    raise SystemExit(int((here / "version_code.txt").read_text(encoding="utf-8")))
if args == ["--help"]:
    sys.stdout.write((here / "help.txt").read_text(encoding="utf-8"))
    raise SystemExit(0)
output = args[args.index("-o") + 1] if "-o" in args else None
if (here / "sleep.txt").is_file():
    if output is not None:
        Path(output).write_bytes((here / "document.json").read_bytes())
    time.sleep(int((here / "sleep.txt").read_text(encoding="utf-8")))
if (here / "skip-output.txt").is_file():
    raise SystemExit(int((here / "code.txt").read_text(encoding="utf-8")))
if output is not None:
    Path(output).write_bytes((here / "document.json").read_bytes())
raise SystemExit(int((here / "code.txt").read_text(encoding="utf-8")))
"""
_SEMGREP = """#!/usr/bin/env python3
import sys

args = sys.argv[1:]
if args == ["--version"]:
    sys.stdout.write("semgrep 1.2.3\\n")
    raise SystemExit(0)
sys.stdout.write("Usage: semgrep scan\\n")
raise SystemExit(0)
"""


def _config(path: Path | None, *, strict: bool = False) -> ScanConfig:
    return ScanConfig(
        detect=DetectLimits(),
        strict_tools=strict,
        fail_on="none",
        history=False,
        semgrep_config=path,
        component_overrides=(),
        ignores=(),
    )


def _context(
    tmp_path: Path,
    *,
    config: Path | None = None,
    target: Path | None = None,
    strict: bool = False,
) -> ScanContext:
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
        config=_config(config, strict=strict),
        authorization=Authorization(attested=True),
        work_dir=work,
    )


def _python_tree(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text("flask==1.0\n", encoding="utf-8")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    return root


def _install_fake(
    tmp_path: Path,
    *,
    help_text: str = _HELP_READY,
    document: bytes = b'{"results": []}\n',
    code: int = 0,
    version: str = "bandit 1.9.4\n  python version = 3.13.7\n",
    version_code: int = 0,
    version_sleep: int | None = None,
    sleep: int | None = None,
    skip_output: bool = False,
) -> Path:
    folder = tmp_path / "fake-bin"
    folder.mkdir(exist_ok=True)
    script = folder / "bandit"
    script.write_text(_SCRIPT, encoding="utf-8")
    script.chmod(0o755)
    (folder / "help.txt").write_text(help_text, encoding="utf-8")
    (folder / "document.json").write_bytes(document)
    (folder / "code.txt").write_text(f"{code}\n", encoding="utf-8")
    (folder / "version_code.txt").write_text(f"{version_code}\n", encoding="utf-8")
    (folder / "version.txt").write_text(version, encoding="utf-8")
    if version_sleep is not None:
        (folder / "version-sleep.txt").write_text(f"{version_sleep}\n", encoding="utf-8")
    if sleep is not None:
        (folder / "sleep.txt").write_text(f"{sleep}\n", encoding="utf-8")
    if skip_output:
        (folder / "skip-output.txt").write_text("1\n", encoding="utf-8")
    return script


def _install_semgrep(tmp_path: Path) -> Path:
    folder = tmp_path / "semgrep-bin"
    folder.mkdir()
    script = folder / "semgrep"
    script.write_text(_SEMGREP, encoding="utf-8")
    script.chmod(0o755)
    return script


def _use_fake(monkeypatch: pytest.MonkeyPatch, script: Path | None) -> None:
    def which(name: str) -> str | None:
        if name == "bandit" and script is not None:
            return str(script)
        return None

    monkeypatch.setattr("sentinel.scanners.bandit.shutil.which", which)


def _run(ctx: ScanContext, scanner: BanditScanner | None = None):
    return run_scan(
        ctx,
        (scanner or BanditScanner(),),
        dynamic=UnavailableDynamicRuntime(),
        store=None,
    )


def _invocations(script: Path) -> list[dict[str, object]]:
    log = script.parent / "invocations.jsonl"
    if not log.is_file():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


def _scan_rows(script: Path) -> list[dict[str, object]]:
    return [row for row in _invocations(script) if "-r" in row["argv"]]


def _document(results: list[object]) -> bytes:
    payload = {"errors": [{"filename": "noise"}], "metrics": {"_totals": {}}, "results": results}
    return json.dumps(payload).encode("utf-8")


def _result(filename: str = "app.py", **overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "code": "password=supersecret\n",
        "filename": filename,
        "issue_confidence": "HIGH",
        "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
        "issue_severity": "MEDIUM",
        "issue_text": "Possible SQL injection.",
        "line_number": 3,
        "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b608.html",
        "test_id": "B608",
        "test_name": "hardcoded_sql_expressions",
    }
    row.update(overrides)
    return row


def _flag(argv: object, name: str) -> str | None:
    if not isinstance(argv, list):
        return None
    if name not in argv:
        return None
    index = argv.index(name)
    if index + 1 >= len(argv):
        return None
    value = argv[index + 1]
    if not isinstance(value, str):
        return None
    return value


def test_supports_only_python_components() -> None:
    scanner = BanditScanner()
    assert scanner.name == "bandit"
    assert scanner.version == __version__
    assert scanner.timeout_s == 300
    assert scanner.rule_pack_version is None
    python = Component(
        component_id=".",
        root=Path("."),
        languages=(Language.PYTHON,),
        frameworks=(),
        evidence=(),
        kind=ComponentKind.APPLICATION,
    )
    other = Component(
        component_id="go",
        root=Path("go"),
        languages=(Language.GO,),
        frameworks=(),
        evidence=(),
        kind=ComponentKind.APPLICATION,
    )
    assert scanner.supports(python) is True
    assert scanner.supports(other) is False


def test_missing_binary_skips_without_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_fake(monkeypatch, None)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert not report.scanners.executed
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (NOT_FOUND_REASON, False)
    ]
    assert report.findings == []


def test_version_failure_does_not_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _install_fake(tmp_path, version_code=2)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert not report.scanners.executed
    assert report.scanners.skipped[0].reason == VERSION_FAILED_REASON
    assert report.scanners.skipped[0].failed is True
    assert _scan_rows(script) == []


def test_version_oserror_is_a_failed_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("boom")

    monkeypatch.setattr("sentinel.scanners.bandit.subprocess.Popen", boom)
    monkeypatch.setattr("sentinel.scanners.bandit.shutil.which", lambda name: "/usr/bin/bandit")
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.scanners.skipped[0].reason == VERSION_FAILED_REASON
    assert report.scanners.skipped[0].failed is True
    assert not report.scanners.executed


def test_version_probe_timeout_does_not_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sentinel.scanners.bandit._PROBE_TIMEOUT_S", 1)
    script = _install_fake(tmp_path, version_sleep=30)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert not report.scanners.executed
    assert report.scanners.skipped[0].reason == VERSION_FAILED_REASON
    assert report.scanners.skipped[0].failed is True
    assert _scan_rows(script) == []


def test_empty_version_line_still_scans_and_records_no_tool_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, version="\n")
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.scanners.executed[0].status == "executed"
    assert report.scanners.executed[0].tool_version is None
    assert report.findings == []


def test_first_version_line_is_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _install_fake(tmp_path)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.scanners.executed[0].tool_version == "bandit 1.9.4"
    assert report.scanners.executed[0].version == "0.0.1"


def test_semgrep_available_disables_bandit_without_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    semgrep = _install_semgrep(tmp_path)

    def which(name: str) -> str | None:
        if name == "bandit":
            raise AssertionError(name)
        if name == "semgrep":
            return str(semgrep)
        return None

    # bandit and semgrep import the same shutil module.
    monkeypatch.setattr("sentinel.scanners.bandit.shutil.which", which)
    config = tmp_path / "rules.yml"
    config.write_text("rules: []\n", encoding="utf-8")
    report = _run(_context(tmp_path, config=config, target=_python_tree(tmp_path), strict=True))
    assert report.strict_failure is False
    assert not report.scanners.executed
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (BANDIT_DISABLED_REASON, False)
    ]


def test_semgrep_config_without_a_binary_still_runs_bandit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path)

    def which(name: str) -> str | None:
        if name == "bandit":
            return str(script)
        return None

    monkeypatch.setattr("sentinel.scanners.bandit.shutil.which", which)
    config = tmp_path / "rules.yml"
    config.write_text("rules: []\n", encoding="utf-8")
    report = _run(_context(tmp_path, config=config, target=_python_tree(tmp_path)))
    assert report.scanners.executed[0].status == "executed"
    assert _scan_rows(script)


def test_non_python_tree_does_not_launch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "go.mod").write_text("module example.com/tree\n\ngo 1.22\n", encoding="utf-8")
    script = _install_fake(tmp_path)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings == []
    assert _scan_rows(script) == []
    assert report.scanners.executed == []


def test_valid_result_maps_one_potential_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    script = _install_fake(tmp_path, document=_document([_result()]))
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path, target=root)
    report = _run(ctx)
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.title == "B608"
    assert finding.evidence.rule_id == "B608"
    assert finding.severity == Severity.MEDIUM
    assert finding.confidence == Confidence.HIGH
    assert finding.kind == FindingKind.POTENTIAL
    assert finding.cve is None
    assert finding.cwe == "CWE-78"
    assert finding.location.path == "app.py"
    assert finding.location.line == 3
    assert finding.component_id == "."
    assert finding.scanner == "bandit"
    assert finding.scanner_version == "0.0.1"
    assert finding.evidence.rule_pack_version is None
    assert finding.false_positive_notes == PATTERN_DISCLAIMER
    assert finding.references == ["https://bandit.readthedocs.io/en/1.9.4/plugins/b608.html"]
    assert "hardcoded_sql_expressions" not in finding.title
    assert "supersecret" not in report.model_dump_json()
    assert "noise" not in report.model_dump_json()
    ini = ctx.work_dir / "sentinel-bandit.ini"
    assert ini.read_text(encoding="utf-8") == _INI_TEXT
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert "-x" not in argv
    assert "-f" in argv and argv[argv.index("-f") + 1] == "json"
    assert "-q" in argv
    assert "--exit-zero" in argv
    assert _flag(argv, "--ini") == str(ini)
    output = _flag(argv, "-o")
    assert output is not None
    assert Path(output).parent == ctx.work_dir
    assert Path(output).name == "bandit-root.json"
    assert _scan_rows(script)[0]["cwd"] == str(ctx.work_dir)


def test_severity_and_confidence_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = [
        _result(issue_severity="LOW", issue_confidence="LOW", test_id="B101"),
        _result(issue_severity="MEDIUM", issue_confidence="MEDIUM", test_id="B102"),
        _result(issue_severity="HIGH", issue_confidence="HIGH", test_id="B103"),
        _result(issue_severity="CRITICAL", test_id="B104"),
        _result(issue_severity="high", test_id="B105"),
        _result(test_id="B106", issue_confidence="UNDEFINED"),
        _result(test_id="B107"),
    ]
    results[6].pop("issue_confidence")
    script = _install_fake(tmp_path, document=_document(results))
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    by_rule = {item.evidence.rule_id: item for item in report.findings}
    assert set(by_rule) == {"B101", "B102", "B103", "B106", "B107"}
    assert by_rule["B101"].severity == Severity.LOW
    assert by_rule["B101"].confidence == Confidence.LOW
    assert by_rule["B102"].severity == Severity.MEDIUM
    assert by_rule["B103"].severity == Severity.HIGH
    assert by_rule["B103"].severity != Severity.CRITICAL
    assert by_rule["B106"].confidence == Confidence.LOW
    assert by_rule["B107"].confidence == Confidence.LOW
    assert report.limitations.count(SEVERITY_REASON) == 2
    assert report.limitations.count(CONFIDENCE_REASON) == 2


def test_missing_test_id_and_empty_message_drop_only_that_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = [
        _result(test_id="B201"),
        _result(test_id=""),
        _result(test_id="B202", issue_text="  "),
        {"test_name": "not-an-id", "issue_severity": "LOW", "issue_text": "x"},
        "not-an-object",
    ]
    script = _install_fake(tmp_path, document=_document(results))
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert [item.evidence.rule_id for item in report.findings] == ["B201"]
    assert MISSING_ID_REASON in report.limitations
    assert EMPTY_REMEDIATION_REASON in report.limitations
    assert INVALID_RESULT_REASON in report.limitations


def test_line_cwe_and_reference_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    long_url = "https://example.test/" + ("a" * 500)
    results = [
        _result(test_id="B301", line_number=0),
        _result(test_id="B302", line_number=True),
        _result(test_id="B303", issue_cwe={"id": "78"}),
        _result(test_id="B304", issue_cwe={"id": -1}),
        _result(test_id="B305", more_info="http://example.test/b305"),
        _result(test_id="B306", more_info=long_url),
        _result(test_id="B307", issue_cwe={"id": 502}),
    ]
    results[1]["line_number"] = True
    script = _install_fake(tmp_path, document=_document(results))
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    by_rule = {item.evidence.rule_id: item for item in report.findings}
    assert by_rule["B301"].location.line is None
    assert by_rule["B302"].location.line is None
    assert by_rule["B303"].cwe is None
    assert by_rule["B304"].cwe is None
    assert by_rule["B305"].references == []
    assert by_rule["B306"].references == []
    assert by_rule["B307"].cwe == "CWE-502"
    assert "finding dropped, invalid line" not in report.limitations


def test_empty_results_are_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _install_fake(tmp_path, document=_document([]))
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert report.scanners.skipped == []
    assert report.scanners.executed[0].status == "executed"
    assert report.scanners.executed[0].finding_count == 0


@pytest.mark.parametrize(
    "document",
    [
        b"not-json",
        b"[1, 2]",
        b'{"results": null}',
        b"{}",
        b'{"results": {"test_id": "B608"}}',
        b'{"errors": []}',
    ],
)
def test_invalid_documents_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, document: bytes
) -> None:
    script = _install_fake(tmp_path, document=document)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert report.scanners.skipped[0].reason == NON_JSON_REASON
    assert report.scanners.skipped[0].failed is True


@pytest.mark.parametrize("code", [1, 2])
def test_nonzero_exit_with_valid_json_is_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    script = _install_fake(tmp_path, document=_document([_result()]), code=code)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert [item.evidence.rule_id for item in report.findings] == ["B608"]
    assert report.scanners.skipped == []


def test_nonzero_exit_with_garbage_is_non_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, document=b"traceback", code=2)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert report.scanners.skipped[0].reason == NON_JSON_REASON
    assert report.scanners.skipped[0].failed is True


def test_missing_output_file_is_non_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, skip_output=True)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert report.scanners.skipped[0].reason == NON_JSON_REASON


def test_help_without_exit_zero_runs_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_HELP_NO_EXIT, document=_document([_result()]), code=1)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert [item.evidence.rule_id for item in report.findings] == ["B608"]
    rows = _scan_rows(script)
    assert len(rows) == 1
    argv = rows[0]["argv"]
    assert isinstance(argv, list)
    assert "--exit-zero" not in argv
    assert "-q" in argv
    assert "-f" in argv


def test_help_without_ini_still_runs_when_no_project_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, help_text=_HELP_NO_INI)
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path, target=_python_tree(tmp_path))
    report = _run(ctx)
    assert report.scanners.executed[0].status == "executed"
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert "--ini" not in argv
    assert not (ctx.work_dir / "sentinel-bandit.ini").exists()


def test_project_bandit_file_is_not_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    forbidden = tmp_path / "bandit-output-must-not-be-created.json"
    (root / ".bandit").write_text(
        f"[bandit]\noutput = {forbidden}\n",
        encoding="utf-8",
    )
    script = _install_fake(tmp_path, document=_document([_result()]))
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path, target=root)
    report = _run(ctx)
    assert report.findings
    assert not forbidden.exists()
    argv = _scan_rows(script)[0]["argv"]
    ini = _flag(argv, "--ini")
    output = _flag(argv, "-o")
    assert ini is not None and Path(ini).parent == ctx.work_dir
    assert output is not None and Path(output).parent == ctx.work_dir
    assert str(forbidden) not in _SOURCE.read_text(encoding="utf-8")


def test_symlink_named_bandit_without_ini_skips_before_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    outside = tmp_path.parent / f"bandit-dot-{uuid.uuid4().hex}"
    outside.write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
    try:
        (root / ".bandit").symlink_to(outside)
        script = _install_fake(tmp_path, help_text=_HELP_NO_INI)
        _use_fake(monkeypatch, script)
        report = _run(_context(tmp_path, target=root))
    finally:
        outside.unlink(missing_ok=True)
    assert _scan_rows(script) == []
    assert report.scanners.skipped[0].reason == CONFIG_REASON
    assert report.scanners.skipped[0].failed is False
    assert _CANARY not in report.model_dump_json()


def test_bandit_file_inside_a_skipped_directory_does_not_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    nested = root / "node_modules"
    nested.mkdir()
    (nested / ".bandit").write_bytes(FIXTURE.read_bytes())
    (root / "app.csproj").write_text("<Project></Project>\n", encoding="utf-8")
    blocked = root / "bin"
    blocked.mkdir()
    (blocked / ".bandit").write_bytes(FIXTURE.read_bytes())
    script = _install_fake(tmp_path, help_text=_HELP_NO_INI)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.scanners.executed[0].status == "executed"
    assert _scan_rows(script)


def test_bandit_file_below_depth_8_does_not_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    deep = root.joinpath(*[f"d{level}" for level in range(1, 10)])
    deep.mkdir(parents=True)
    (deep / ".bandit").write_bytes(FIXTURE.read_bytes())
    script = _install_fake(tmp_path, help_text=_HELP_NO_INI)
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.scanners.executed[0].status == "executed"


def test_outside_symlink_without_a_nofollow_flag_skips_before_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    outside = tmp_path.parent / f"bandit-outside-{uuid.uuid4().hex}"
    outside.write_text(_CANARY + "\n", encoding="utf-8")
    try:
        (root / "linked.py").symlink_to(outside)
        script = _install_fake(tmp_path)
        _use_fake(monkeypatch, script)
        report = _run(_context(tmp_path, target=root))
    finally:
        outside.unlink(missing_ok=True)
    assert _scan_rows(script) == []
    assert report.scanners.skipped[0].reason == NOFOLLOW_REASON
    assert report.scanners.skipped[0].failed is False
    assert _CANARY not in report.model_dump_json()


def test_nofollow_token_comes_from_help(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    outside = tmp_path.parent / f"bandit-follow-{uuid.uuid4().hex}"
    outside.write_text(_CANARY + "\n", encoding="utf-8")
    try:
        (root / "linked.py").symlink_to(outside)
        script = _install_fake(tmp_path, help_text=_HELP_NOFOLLOW)
        _use_fake(monkeypatch, script)
        _run(_context(tmp_path, target=root))
    finally:
        outside.unlink(missing_ok=True)
    argv = _scan_rows(script)[0]["argv"]
    assert isinstance(argv, list)
    assert argv.count("--sentinel-nofollow") == 1
    assert "--sentinel-nofollow" not in _SOURCE.read_text(encoding="utf-8")


def test_outside_symlink_result_rejects_the_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    outside = tmp_path / "outside-target.txt"
    outside.write_text("secret\n", encoding="utf-8")
    link = root / "linked.py"
    link.symlink_to(outside)
    script = _install_fake(
        tmp_path,
        help_text=_HELP_NOFOLLOW,
        document=_document(
            [
                _result(test_id="B-KEEP"),
                _result("linked.py", test_id="B-LINK"),
            ]
        ),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert _scan_rows(script)
    assert report.findings == []
    assert report.scanners.executed[0].status == "failed"
    assert report.scanners.executed[0].reason == OUTSIDE_TARGET_REASON
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (OUTSIDE_TARGET_REASON, True)
    ]
    assert "dropped 1 tool paths outside target" in report.limitations
    assert "B-KEEP" not in report.model_dump_json()
    assert "B-LINK" not in report.model_dump_json()


def test_escaping_path_fails_the_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        document=_document([_result(test_id="B-KEEP"), _result("../../etc/passwd", test_id="B-OUT")]),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert report.scanners.executed[0].status == "failed"
    assert report.scanners.executed[0].reason == OUTSIDE_TARGET_REASON
    assert [(item.reason, item.failed) for item in report.scanners.skipped] == [
        (OUTSIDE_TARGET_REASON, True)
    ]
    assert "dropped 1 tool paths outside target" in report.limitations
    assert "B-KEEP" not in report.model_dump_json()


def test_nul_backslash_and_empty_paths_drop_only_that_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        document=_document(
            [
                _result(test_id="B-KEEP"),
                _result("bad\x00name", test_id="B-NUL"),
                _result("bad\\name", test_id="B-SLASH"),
                _result("", test_id="B-EMPTY"),
                _result(test_id="B-MISSING", filename=None),
            ]
        ),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert [item.evidence.rule_id for item in report.findings] == ["B-KEEP"]
    assert NUL_PATH_REASON in report.limitations
    assert BACKSLASH_PATH_REASON in report.limitations
    assert EMPTY_PATH_REASON in report.limitations
    assert MISSING_PATH_REASON in report.limitations
    assert OUTSIDE_TARGET_REASON not in report.model_dump_json()


def test_long_inside_path_drops_only_that_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        document=_document([_result(test_id="B-KEEP"), _result("a" * 1025, test_id="B-LONG")]),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert [item.evidence.rule_id for item in report.findings] == ["B-KEEP"]
    assert LONG_PATH_REASON in report.limitations


def test_long_outside_path_fails_with_no_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        document=_document(
            [_result(test_id="B-KEEP"), _result("/" + ("b" * 1024), test_id="B-OUT")]
        ),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert "B-KEEP" not in report.model_dump_json()
    assert report.scanners.skipped[0].reason == OUTSIDE_TARGET_REASON
    assert report.scanners.skipped[0].failed is True


def test_drive_path_fails_the_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(
        tmp_path,
        document=_document(
            [_result(test_id="B-KEEP"), _result("C:/Windows/secret", test_id="B-DRIVE")]
        ),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert report.scanners.skipped[0].reason == OUTSIDE_TARGET_REASON


def test_absolute_inside_path_is_relativized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _python_tree(tmp_path)
    script = _install_fake(
        tmp_path,
        document=_document([_result(str((root / "app.py").resolve()))]),
    )
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=root))
    assert report.findings[0].location.path == "app.py"


def test_duplicate_results_collapse_to_one_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, document=_document([_result(), _result(), _result(test_id="B610")]))
    _use_fake(monkeypatch, script)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert sorted(item.evidence.rule_id for item in report.findings) == ["B608", "B610"]
    assert any(line.startswith("duplicate finding collapsed for bandit B608") for line in report.limitations)


def test_timeout_kills_the_group_and_does_not_parse_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path, document=_document([_result()]), sleep=30)
    _use_fake(monkeypatch, script)
    scanner = BanditScanner()
    assert BanditScanner.timeout_s == 300
    scanner.timeout_s = 1
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)), scanner)
    assert report.findings == []
    assert "B608" not in report.model_dump_json()
    assert report.scanners.executed[0].status == "failed"
    assert report.scanners.executed[0].reason == "timeout after 1s"
    output = _flag(_scan_rows(script)[0]["argv"], "-o")
    assert output is not None
    assert b"B608" in Path(output).read_bytes()


def test_scan_oserror_is_a_scanner_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path)
    _use_fake(monkeypatch, script)
    real = subprocess.Popen

    def popen(argv: list[str], **kwargs: object) -> subprocess.Popen[bytes]:
        if list(argv)[1:] in (["--version"], ["--help"]):
            return real(argv, **kwargs)  # type: ignore[arg-type]
        raise OSError("boom")

    monkeypatch.setattr("sentinel.scanners.bandit.subprocess.Popen", popen)
    report = _run(_context(tmp_path, target=_python_tree(tmp_path)))
    assert report.findings == []
    assert report.scanners.executed[0].reason == "scanner bandit failed: bandit could not be started"


def test_child_env_drops_bandit_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BANDIT_TOKEN", "should-not-pass")
    monkeypatch.setenv("LANG", "C")
    script = _install_fake(tmp_path)
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path, target=_python_tree(tmp_path))
    _run(ctx)
    env = _scan_rows(script)[0]["env"]
    assert isinstance(env, dict)
    assert "BANDIT_TOKEN" not in env
    assert env.get("LANG") == "C"
    assert env.get("HOME") == str(ctx.work_dir)


def test_component_id_cannot_escape_the_work_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _install_fake(tmp_path)
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path, target=_python_tree(tmp_path))
    scanner = BanditScanner()
    component = Component(
        component_id="../etc",
        root=ctx.target if ctx.target is not None else tmp_path,
        languages=(Language.PYTHON,),
        frameworks=(),
        evidence=(),
        kind=ComponentKind.APPLICATION,
    )
    with pytest.raises(ScannerError, match="escaped the work directory"):
        scanner.scan(ctx, ComponentScanTarget(component, ()))
    assert list(ctx.work_dir.iterdir()) == []


def test_parent_exclude_and_duplicate_child_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    api = root / "apps" / "api"
    go = root / "apps" / "go"
    api.mkdir(parents=True)
    go.mkdir()
    (root / "requirements.txt").write_text("flask==1.0\n", encoding="utf-8")
    (api / "requirements.txt").write_text("flask==1.0\n", encoding="utf-8")
    (api / "app.py").write_text("x = 1\n", encoding="utf-8")
    (go / "go.mod").write_text("module example.com/go\n\ngo 1.22\n", encoding="utf-8")
    child_file = str((api / "app.py").resolve())
    script = _install_fake(tmp_path, document=_document([_result(child_file)]))
    _use_fake(monkeypatch, script)
    ctx = _context(tmp_path, target=root)
    report = _run(ctx)
    rows = _scan_rows(script)
    assert len(rows) == 2
    by_root = {Path(str(_flag(row["argv"], "-r"))).resolve(): row for row in rows}
    assert go.resolve() not in by_root
    parent = by_root[root.resolve()]
    child = by_root[api.resolve()]
    excluded = _flag(parent["argv"], "-x")
    assert excluded is not None
    excluded_paths = {Path(part).resolve() for part in excluded.split(",")}
    assert api.resolve() in excluded_paths
    assert go.resolve() in excluded_paths
    assert _flag(child["argv"], "-x") is None
    assert Path(str(_flag(parent["argv"], "-o"))).name == "bandit-root.json"
    assert Path(str(_flag(child["argv"], "-o"))).name == "bandit-apps__api.json"
    assert len(report.findings) == 1
    assert report.findings[0].location.path == "apps/api/app.py"
    assert report.findings[0].component_id == "apps/api"
    assert any(
        line.startswith("duplicate finding collapsed for bandit B608") for line in report.limitations
    )


def test_adapter_source_does_not_import_bandit_docker_or_history() -> None:
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert "bandit" not in imported
    assert "docker" not in imported
    assert not any(name == "sentinel.history" or name.startswith("sentinel.history.") for name in imported)
    text = _SOURCE.read_text(encoding="utf-8")
    assert "bandit 1.9.4" not in text
    assert "--sentinel-nofollow" not in text
