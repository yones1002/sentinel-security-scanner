"""CLI exit codes. Refusals happen before a scan and before any socket."""

from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentinel.cli import _nested_unreadable, app, parse_scan_url
from sentinel.config import DetectLimits, load_scan_config
from sentinel.detect import Detection
from sentinel.errors import AuthorizationError, UsageError
from sentinel.fs import open_confined_directory
from sentinel.models import Component, ComponentKind
from sentinel.protocols import ProbeResult, ScannerSkip, ScanPluginResult
from sentinel.sandbox.unavailable import DYNAMIC_UNAVAILABLE
from sentinel.scanners.semgrep import NO_CONFIG_REASON, NON_JSON_REASON, SEMGREPIGNORE_REASON
from sentinel.scanners.surface import SurfaceScanner

runner = CliRunner()
AUTH = (
    "dynamic scanning requires --authorized; "
    "refusing before any network or container operation"
)


def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network operation")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "socket", refuse)


def _block_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("run_scan")

    monkeypatch.setattr("sentinel.cli.run_scan", refuse)


@pytest.mark.parametrize("inside", [False, True], ids=["external", "in-project"])
@pytest.mark.parametrize("problem", [ValueError, RecursionError])
def test_config_parser_limits_return_a_clean_cli_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inside: bool,
    problem: type[Exception],
) -> None:
    target = tmp_path / "project"
    target.mkdir()
    config = (target if inside else tmp_path) / "sentinel.toml"
    config.write_text("# harmless fixture\n", encoding="utf-8")

    def parse(_text: str) -> object:
        raise problem("simulated parser failure")

    monkeypatch.setattr("sentinel.config.tomllib.loads", parse)
    _block_scan(monkeypatch)
    result = runner.invoke(app, ["scan", str(target), "--config", str(config)])
    assert result.exit_code == 1
    assert "malformed config" in result.stderr
    assert "simulated parser failure" not in result.stderr
    assert isinstance(result.exception, SystemExit)


@pytest.mark.skipif(os.name != "posix", reason="POSIX byte filenames")
@pytest.mark.parametrize("strict", [False, True])
def test_scan_reports_unsupported_utf8_names_without_losing_valid_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, strict: bool,
) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / ".env").write_text("placeholder\n", encoding="utf-8")
    (root / "go.mod").write_text("module example.invalid/demo\n\ngo 1.22\n", encoding="utf-8")
    os.mkdir(os.fsencode(root) + b"/legacy-\xff")
    (root / os.fsdecode(b"\xff.env")).write_bytes(b"fixture only")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "history"))

    class NoExternalProbe:
        name = "semgrep"
        modes = frozenset({"static"})

        def probe(self, _ctx: object) -> object:
            raise AssertionError("external probe must not run on a skipped tree")

    monkeypatch.setattr(
        "sentinel.cli.builtin_scanners", lambda: (SurfaceScanner(), NoExternalProbe()),
    )
    options = ["--strict-tools"] if strict else []
    result = runner.invoke(app, ["scan", str(root), "--format", "json", "--history", *options])

    assert result.exit_code == (2 if strict else 0), result.output
    report = json.loads(result.stdout)
    assert report["strict_failure"] is strict
    assert report["limitations"].count("paths skipped: filenames are not valid UTF-8") == 1
    assert any(f["location"]["path"] == ".env" for f in report["findings"])
    assert report["components"][0]["languages"] == ["go"]
    skipped = report["scanners"]["skipped"]
    assert any(
        row["name"] == "semgrep" and "not valid UTF-8" in row["reason"]
        for row in skipped
    )
    history = runner.invoke(app, ["history", "list"])
    assert history.exit_code == 0
    assert report["scan_id"] in history.stdout
    detected = runner.invoke(app, ["detect", str(root)])
    assert detected.exit_code == 0
    assert "paths skipped: filenames are not valid UTF-8" in detected.stderr


@pytest.mark.skipif(os.name != "posix", reason="POSIX byte filenames")
@pytest.mark.parametrize("command", ["detect", "scan"])
def test_cli_refuses_a_target_path_with_unsupported_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str,
) -> None:
    root = tmp_path / os.fsdecode(b"legacy-\xff")
    root.mkdir()
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "history"))
    options = ["--history"] if command == "scan" else []
    result = runner.invoke(app, [command, str(root), *options])
    assert result.exit_code == 1
    assert "target path is not valid UTF-8" in result.stderr
    assert isinstance(result.exception, SystemExit)
    assert not (tmp_path / "history").exists()


def test_scan_accepts_an_explicit_local_semgrep_rules_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "fixture"
    root.mkdir()
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    seen: list[Path | None] = []
    original = load_scan_config

    def capture(*args, **kwargs):
        loaded = original(*args, **kwargs)
        seen.append(loaded.config.semgrep_config)
        return loaded

    monkeypatch.setattr("sentinel.cli.load_scan_config", capture)
    monkeypatch.setattr("sentinel.cli.builtin_scanners", lambda: (SurfaceScanner(),))
    _block_network(monkeypatch)
    result = runner.invoke(app, ["scan", str(root), "--semgrep-config", str(rules)])
    assert result.exit_code == 0, result.stderr
    assert seen == [rules]


@pytest.mark.parametrize("location", ["missing", "in-target", "alias-into-target", "directory"])
def test_scan_refuses_untrusted_or_unusable_semgrep_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, location: str,
) -> None:
    root = tmp_path / "fixture"
    root.mkdir()
    local = root / "rules.yml"
    local.write_text("rules: []\n", encoding="utf-8")
    candidate = tmp_path / "rules.yml"
    if location == "in-target":
        candidate = local
    elif location == "alias-into-target":
        candidate.symlink_to(local)
    elif location == "directory":
        candidate.mkdir()
    _block_scan(monkeypatch)
    _block_network(monkeypatch)
    result = runner.invoke(app, ["scan", str(root), "--semgrep-config", str(candidate)])
    assert result.exit_code == 1
    expected = ("outside the scan target" if location in {"in-target", "alias-into-target"}
                else "local rules file")
    assert expected in result.stderr


@pytest.mark.parametrize("inside", [False, True], ids=["external", "in-project"])
def test_scan_accepts_only_an_external_osv_offline_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inside: bool,
) -> None:
    target = tmp_path / "fixture"
    target.mkdir()
    cache = (target if inside else tmp_path) / "offline-db"
    cache.mkdir()
    seen: list[Path | None] = []

    def capture(*args, **kwargs):
        loaded = load_scan_config(*args, **kwargs)
        seen.append(loaded.config.osv_offline_db)
        return loaded

    monkeypatch.setattr("sentinel.cli.load_scan_config", capture)
    monkeypatch.setattr("sentinel.cli.builtin_scanners", lambda: (SurfaceScanner(),))
    _block_network(monkeypatch)
    result = runner.invoke(app, ["scan", str(target), "--osv-offline-db", str(cache)])
    if inside:
        assert result.exit_code == 1
        assert "outside the scan target" in result.stderr
        assert seen == []
    else:
        assert result.exit_code == 0, result.stderr
        assert seen == [cache]


def test_dynamic_without_authorization_exits_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    result = runner.invoke(app, ["scan", "--dynamic", str(tmp_path)])
    assert result.exit_code == 4
    assert AUTH in result.stderr


def test_dynamic_with_authorization_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    result = runner.invoke(app, ["scan", "--dynamic", "--authorized", str(tmp_path)])
    assert result.exit_code == 1
    assert DYNAMIC_UNAVAILABLE in result.stderr


def test_authorized_loopback_url_exits_1(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    result = runner.invoke(app, ["scan", "--url", "http://127.0.0.1", "--authorized"])
    assert result.exit_code == 1
    assert DYNAMIC_UNAVAILABLE in result.stderr
    assert parse_scan_url("http://[::1]/health", {"localhost", "127.0.0.1", "::1"}) == "::1"


def test_malformed_url_exits_1(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    result = runner.invoke(app, ["scan", "--url", r"http://127.0.0.1@evil.example/"])
    assert result.exit_code == 1
    assert "URL must not contain a backslash or userinfo" in result.stderr
    with pytest.raises(UsageError, match="URL scheme must be http or https"):
        parse_scan_url("ftp://127.0.0.1", {"127.0.0.1"})


def test_host_outside_the_allowlist_exits_4(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    result = runner.invoke(app, ["scan", "--url", "http://evil.example", "--authorized"])
    assert result.exit_code == 4
    assert "host evil.example is not on the allowlist" in result.stderr
    with pytest.raises(AuthorizationError, match="not on the allowlist"):
        parse_scan_url("http://evil.example", {"localhost", "127.0.0.1", "::1"})


def test_duplicate_component_id_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    component = Component(
        component_id=".",
        root=target,
        languages=(),
        frameworks=(),
        evidence=(),
        kind=ComponentKind.REPOSITORY,
    )

    def duplicate(_path: Path, _limits: object = None) -> Detection:
        return Detection((component, component), (), False)

    monkeypatch.setattr("sentinel.engine.detect", duplicate)
    result = runner.invoke(app, ["scan", str(target)])
    assert result.exit_code == 2
    assert "duplicate component_id ." in result.stderr


def test_threshold_and_fail_on_none(tmp_path: Path) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    canary = "CANARY-CLI-SHOULD-NOT-APPEAR"
    (target / ".env").write_text(canary + "\n", encoding="utf-8")
    high = runner.invoke(app, ["scan", "--fail-on", "high", str(target)])
    assert high.exit_code == 3
    assert "Scan:" in high.stdout
    assert canary not in high.stdout
    none = runner.invoke(app, ["scan", "--fail-on", "none", str(target)])
    assert none.exit_code == 0
    assert "sentinel.surface.env-file" in none.stdout
    critical = runner.invoke(app, ["scan", "--fail-on", "critical", str(target)])
    assert critical.exit_code == 0


def test_static_scan_writes_markdown_and_json(tmp_path: Path) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    (target / "go.mod").write_text("module example.com/tree\n\ngo 1.22\n", encoding="utf-8")
    output = tmp_path / "report.md"
    result = runner.invoke(app, ["scan", "--output", str(output), str(target)])
    assert result.exit_code == 0
    assert result.stdout == ""
    text = output.read_text(encoding="utf-8")
    assert text.startswith("# Sentinel scan\n")
    assert "\nScan: " in text
    rendered = runner.invoke(app, ["scan", "--format", "json", str(target)])
    assert rendered.exit_code == 0
    assert rendered.stdout.startswith("{\n")
    assert '"scan_id"' in rendered.stdout


def test_scan_reports_a_clear_error_when_output_is_a_directory(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    result = runner.invoke(app, ["scan", "--output", str(tmp_path), str(target)])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "could not write report" in result.stderr
    assert str(tmp_path) in result.stderr
    assert "Traceback" not in result.stderr


def test_unknown_report_and_empty_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _block_scan(monkeypatch)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    report = runner.invoke(app, ["report", "--scan-id", "00000000-0000-4000-8000-000000000001"])
    assert report.exit_code == 1
    assert "unknown scan_id: 00000000-0000-4000-8000-000000000001" in report.stderr
    assert not (tmp_path / "xdg").exists()
    listed = runner.invoke(app, ["history", "list"])
    assert listed.exit_code == 0
    assert listed.stdout == "scan_id\tstarted_at\ttarget\tfinding_count\n"
    assert not (tmp_path / "xdg").exists()
    unknown = runner.invoke(app, ["scan", "--format", "xml", str(tmp_path)])
    assert unknown.exit_code == 1
    assert "unknown format: xml" in unknown.stderr


def test_html_does_not_override_a_missing_authorization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    result = runner.invoke(app, ["scan", "--dynamic", "--format", "html", str(tmp_path)])
    assert result.exit_code == 4
    assert AUTH in result.stderr
    assert "html format" not in result.stderr


def test_url_without_authorization_exits_4(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    loopback = runner.invoke(app, ["scan", "--url", "http://127.0.0.1"])
    assert loopback.exit_code == 4
    assert AUTH in loopback.stderr
    assert "not on the allowlist" not in loopback.stderr
    outside = runner.invoke(app, ["scan", "--url", "http://example.com"])
    assert outside.exit_code == 4
    assert "host example.com is not on the allowlist" in outside.stderr
    assert AUTH not in outside.stderr


def test_allow_host_still_requires_authorization(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    refused = runner.invoke(
        app,
        ["scan", "--url", "http://example.com", "--allow-host", "Example.COM"],
    )
    assert refused.exit_code == 4
    assert AUTH in refused.stderr
    allowed = runner.invoke(
        app,
        [
            "scan",
            "--url",
            "http://example.com",
            "--allow-host",
            "Example.COM",
            "--authorized",
        ],
    )
    assert allowed.exit_code == 1
    assert DYNAMIC_UNAVAILABLE in allowed.stderr
    suffix = runner.invoke(
        app,
        [
            "scan",
            "--url",
            "http://evil.example.com",
            "--allow-host",
            "example.com",
            "--authorized",
        ],
    )
    assert suffix.exit_code == 4
    assert "host evil.example.com is not on the allowlist" in suffix.stderr


def test_all_mode_follows_the_dynamic_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    refused = runner.invoke(app, ["scan", "--all", str(tmp_path)])
    assert refused.exit_code == 4
    assert AUTH in refused.stderr
    blocked = runner.invoke(app, ["scan", "--all", "--authorized", str(tmp_path)])
    assert blocked.exit_code == 1
    assert DYNAMIC_UNAVAILABLE in blocked.stderr
    assert "docker" not in sys.modules


def test_malformed_urls_exit_1_before_authorization(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    userinfo = runner.invoke(
        app,
        ["scan", "--url", "http://127.0.0.1@evil.example/", "--authorized"],
    )
    assert userinfo.exit_code == 1
    assert "URL must not contain a backslash or userinfo" in userinfo.stderr
    file_url = runner.invoke(app, ["scan", "--url", "file:///tmp/tree"])
    assert file_url.exit_code == 1
    assert "URL scheme must be http or https" in file_url.stderr
    slash = runner.invoke(app, ["scan", "--url", r"http://127.0.0.1\evil"])
    assert slash.exit_code == 1
    assert "URL must not contain a backslash or userinfo" in slash.stderr
    dotted = runner.invoke(app, ["scan", "--url", "http://localhost./"])
    assert dotted.exit_code == 1
    assert "URL hostname is missing or has a trailing dot" in dotted.stderr


def test_parse_scan_url_normalizes_without_a_socket() -> None:
    allowed = {"localhost", "127.0.0.1", "::1"}
    assert parse_scan_url("http://LOCALHOST/health", allowed) == "localhost"
    assert parse_scan_url("http://[0:0:0:0:0:0:0:1]/", allowed) == "::1"
    punycode = "exämple.com".encode("idna").decode("ascii")
    assert parse_scan_url("http://exämple.com/a", {punycode}) == punycode
    with pytest.raises(AuthorizationError, match="host 127.0.0.2 is not on the allowlist"):
        parse_scan_url("http://127.0.0.2", allowed)
    with pytest.raises(UsageError, match="URL hostname is missing or has a trailing dot"):
        parse_scan_url("http://", allowed)


def test_missing_path_and_bad_arguments_exit_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _block_scan(monkeypatch)
    absent = runner.invoke(app, ["scan"])
    assert absent.exit_code == 1
    assert "a path or --url is required" in absent.stderr
    missing = runner.invoke(app, ["scan", "--dynamic", str(tmp_path / "missing")])
    assert missing.exit_code == 1
    assert "path does not exist or is not a directory" in missing.stderr
    both = runner.invoke(app, ["scan", "--static", "--dynamic", str(tmp_path)])
    assert both.exit_code == 1
    assert "choose one of --static, --dynamic, or --all" in both.stderr
    mixed = runner.invoke(app, ["scan", str(tmp_path), "--url", "http://127.0.0.1"])
    assert mixed.exit_code == 1
    assert "pass a path or --url, not both" in mixed.stderr
    static_url = runner.invoke(
        app,
        ["scan", "--static", "--url", "http://127.0.0.1", "--authorized"],
    )
    assert static_url.exit_code == 1
    assert "URL mode cannot be combined with --static" in static_url.stderr
    unknown = runner.invoke(app, ["scan", "--fail-on", "weird", str(tmp_path)])
    assert unknown.exit_code == 1
    assert "unknown fail_on value: weird" in unknown.stderr
    for flag in (
        "--confirm-ambiguous-reads",
        "--semgrep-config",
        "--compare",
        "--start-cmd",
    ):
        rejected = runner.invoke(app, ["scan", flag, str(tmp_path)])
        assert rejected.exit_code == 1, flag


def test_unlistable_root_exits_2_without_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / ".env").write_text("CANARY-CLI-SHOULD-NOT-APPEAR\n", encoding="utf-8")
    monkeypatch.setattr("sentinel.fs.confined_directory_flags", lambda: None)
    result = runner.invoke(app, ["scan", "--fail-on", "high", str(root)])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "target root cannot be listed" in result.stderr


def test_nested_unreadable_directory_exits_2_before_the_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "tree"
    blocked = root / "blocked"
    blocked.mkdir(parents=True)
    canary = "CANARY-CLI-SHOULD-NOT-APPEAR"
    (root / ".env").write_text(canary + "\n", encoding="utf-8")

    def refuse_blocked(
        target: Path, relative: str, expected: tuple[int, int]
    ) -> tuple[int | None, str]:
        if relative == "blocked":
            return None, "permission"
        return open_confined_directory(target, relative, expected)

    monkeypatch.setattr("sentinel.detect.open_confined_directory", refuse_blocked)
    monkeypatch.setattr("sentinel.scanners.surface.open_confined_directory", refuse_blocked)
    result = runner.invoke(app, ["scan", "--fail-on", "high", str(root)])
    assert result.exit_code == 2
    assert "Scan:" in result.stdout
    assert "permission denied: blocked" in result.stdout
    assert canary not in result.stdout


def test_medium_finding_does_not_trip_fail_on_high(tmp_path: Path) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    (target / "wp-config.php").write_text("<?php\n", encoding="utf-8")
    high = runner.invoke(app, ["scan", "--fail-on", "high", str(target)])
    assert high.exit_code == 0
    assert "sentinel.surface.wp-config-in-tree" in high.stdout
    medium = runner.invoke(app, ["scan", "--fail-on", "medium", str(target)])
    assert medium.exit_code == 3
    info = runner.invoke(app, ["scan", "--fail-on", "informational", str(target)])
    assert info.exit_code == 3


def test_threshold_still_writes_the_output_file(tmp_path: Path) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    (target / ".env").write_text("CANARY-CLI-SHOULD-NOT-APPEAR\n", encoding="utf-8")
    output = tmp_path / "report.md"
    result = runner.invoke(
        app,
        ["scan", "--fail-on", "high", "--output", str(output), str(target)],
    )
    assert result.exit_code == 3
    assert result.stdout == ""
    text = output.read_text(encoding="utf-8")
    assert "\nScan: " in text
    assert "CANARY-CLI-SHOULD-NOT-APPEAR" not in text


def test_in_repo_config_cannot_widen_the_scan(tmp_path: Path) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    (target / "sentinel.toml").write_text(
        'authorized = true\nallow_hosts = ["evil.example"]\n\n'
        '[[components]]\npath = "."\nframeworks = ["laravel"]\n',
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        ["scan", "--config", str(target / "sentinel.toml"), str(target)],
    )
    assert result.exit_code == 0
    assert "in-repo sentinel.toml attempted to set authorized, allow_hosts, components" in (
        result.stdout
    )
    assert "laravel" not in result.stdout


def test_history_prune_rejects_missing_or_nonpositive_age() -> None:
    pruned = runner.invoke(app, ["history", "prune"])
    assert pruned.exit_code == 1
    assert "--older-than" in pruned.stderr
    aged = runner.invoke(app, ["history", "prune", "--older-than", "0"])
    assert aged.exit_code == 1
    assert "--older-than" in aged.stderr


def test_cap_limitations() -> None:
    assert not _nested_unreadable(
        ["detection stopped: file cap 2 reached; results are incomplete"]
    )
    assert not _nested_unreadable(["skipped symlink outside target: leak"])
    assert not _nested_unreadable(["refused directory symlink: sub"])
    assert _nested_unreadable(["unreadable directory: blocked"])
    assert _nested_unreadable(["permission denied: blocked"])


def _load(text: str) -> dict[str, object]:
    loaded = json.loads(text)
    assert isinstance(loaded, dict)
    return loaded


def _rows(document: dict[str, object], section: str) -> list[dict[str, object]]:
    scanners = document["scanners"]
    assert isinstance(scanners, dict)
    rows = scanners[section]
    assert isinstance(rows, list)
    found: list[dict[str, object]] = []
    for row in rows:
        assert isinstance(row, dict)
        found.append(row)
    return found


def _executed(document: dict[str, object]) -> list[str]:
    names: list[str] = []
    for row in _rows(document, "executed"):
        name = row["name"]
        assert isinstance(name, str)
        names.append(name)
    return names


def _skipped(document: dict[str, object]) -> list[tuple[str, str, bool]]:
    found: list[tuple[str, str, bool]] = []
    for row in _rows(document, "skipped"):
        name = row["name"]
        reason = row["reason"]
        failed = row["failed"]
        assert isinstance(name, str)
        assert isinstance(reason, str)
        assert isinstance(failed, bool)
        found.append((name, reason, failed))
    return found


def _install_ready_semgrep(monkeypatch: pytest.MonkeyPatch) -> None:
    def probe(self: object, ctx: object) -> ProbeResult:
        del self, ctx
        return ProbeResult(True, "semgrep 1.2.3", None)

    def scan(self: object, ctx: object, target: object) -> ScanPluginResult:
        del self, ctx, target
        return ScanPluginResult(findings=())

    monkeypatch.setattr("sentinel.scanners.semgrep.SemgrepScanner.probe", probe)
    monkeypatch.setattr("sentinel.scanners.semgrep.SemgrepScanner.scan", scan)


def _install_ready_osv(monkeypatch: pytest.MonkeyPatch) -> None:
    def probe(self: object, ctx: object) -> ProbeResult:
        del self, ctx
        return ProbeResult(True, "osv-scanner 2.7.1", None)

    def scan(self: object, ctx: object, target: object) -> ScanPluginResult:
        del self, ctx, target
        return ScanPluginResult(findings=())

    monkeypatch.setattr("sentinel.scanners.osv.OsvScanner.probe", probe)
    monkeypatch.setattr("sentinel.scanners.osv.OsvScanner.scan", scan)


def _install_ready_trivy(monkeypatch: pytest.MonkeyPatch) -> None:
    def probe(self: object, ctx: object) -> ProbeResult:
        del self, ctx
        return ProbeResult(True, "0.76.2", None)

    def scan(self: object, ctx: object, target: object) -> ScanPluginResult:
        del self, ctx, target
        return ScanPluginResult(findings=())

    monkeypatch.setattr("sentinel.scanners.trivy.TrivyScanner.probe", probe)
    monkeypatch.setattr("sentinel.scanners.trivy.TrivyScanner.scan", scan)


def test_missing_semgrep_stays_success_until_strict_tools(tmp_path: Path) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    plain = runner.invoke(app, ["scan", "--format", "json", str(target)])
    assert plain.exit_code == 0
    document = _load(plain.stdout)
    assert document["strict_failure"] is False
    assert "semgrep" not in _executed(document)
    assert ("semgrep", NO_CONFIG_REASON, False) in _skipped(document)
    assert NO_CONFIG_REASON not in document["limitations"]
    output = tmp_path / "report.json"
    strict = runner.invoke(
        app,
        [
            "scan",
            "--strict-tools",
            "--format",
            "json",
            "--output",
            str(output),
            str(target),
        ],
    )
    assert strict.exit_code == 2
    assert strict.stdout == ""
    saved = _load(output.read_text(encoding="utf-8"))
    assert saved["strict_failure"] is True
    assert "surface" in _executed(saved)
    assert "semgrep" not in _executed(saved)
    assert ("semgrep", NO_CONFIG_REASON, False) in _skipped(saved)


def test_strict_failure_outranks_the_finding_threshold(tmp_path: Path) -> None:
    target = tmp_path / "tree"
    target.mkdir()
    canary = "CANARY-CLI-SHOULD-NOT-APPEAR"
    (target / ".env").write_text(canary + "\n", encoding="utf-8")
    high = runner.invoke(app, ["scan", "--fail-on", "high", "--format", "json", str(target)])
    assert high.exit_code == 3
    assert _load(high.stdout)["strict_failure"] is False
    output = tmp_path / "strict.json"
    strict = runner.invoke(
        app,
        [
            "scan",
            "--strict-tools",
            "--fail-on",
            "high",
            "--format",
            "json",
            "--output",
            str(output),
            str(target),
        ],
    )
    assert strict.exit_code == 2
    assert strict.stdout == ""
    text = output.read_text(encoding="utf-8")
    document = _load(text)
    assert document["strict_failure"] is True
    assert canary not in text
    findings = document["findings"]
    assert isinstance(findings, list)
    assert findings
    evidence = findings[0]["evidence"]
    assert isinstance(evidence, dict)
    assert evidence["rule_id"] == "sentinel.surface.env-file"


def test_depth_and_file_caps_do_not_set_strict_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_ready_semgrep(monkeypatch)
    _install_ready_osv(monkeypatch)
    _install_ready_trivy(monkeypatch)
    deep = tmp_path / "deep"
    deep.mkdir()
    nested = deep.joinpath(*(str(level) for level in range(1, 10)))
    nested.mkdir(parents=True)
    (nested / "leaf.txt").write_text("x\n", encoding="utf-8")
    depth = runner.invoke(app, ["scan", "--strict-tools", "--format", "json", str(deep)])
    assert depth.exit_code == 0
    depth_document = _load(depth.stdout)
    assert depth_document["strict_failure"] is False
    assert "semgrep" in _executed(depth_document)
    limitations = depth_document["limitations"]
    assert isinstance(limitations, list)
    note = "detection did not descend below depth 8; deeper paths were not scanned"
    assert note in limitations

    def one_file(*_args: object, **_kwargs: object) -> DetectLimits:
        return DetectLimits(max_files=1)

    monkeypatch.setattr("sentinel.config.DetectLimits", one_file)
    capped = tmp_path / "capped"
    capped.mkdir()
    (capped / "a.txt").write_text("a\n", encoding="utf-8")
    (capped / "b.txt").write_text("b\n", encoding="utf-8")
    files = runner.invoke(app, ["scan", "--strict-tools", "--format", "json", str(capped)])
    assert files.exit_code == 0
    file_document = _load(files.stdout)
    assert file_document["strict_failure"] is False
    file_limits = file_document["limitations"]
    assert isinstance(file_limits, list)
    assert "detection stopped: file cap 1 reached; results are incomplete" in file_limits


def test_semgrepignore_skip_exits_2_when_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = {"scan": 0}

    def probe(self: object, ctx: object) -> ProbeResult:
        del self, ctx
        return ProbeResult(False, None, SEMGREPIGNORE_REASON, failed=False)

    def scan(self: object, ctx: object, target: object) -> ScanPluginResult:
        del self, ctx, target
        calls["scan"] += 1
        raise AssertionError("semgrep scan")

    monkeypatch.setattr("sentinel.scanners.semgrep.SemgrepScanner.probe", probe)
    monkeypatch.setattr("sentinel.scanners.semgrep.SemgrepScanner.scan", scan)
    target = tmp_path / "tree"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    plain = runner.invoke(app, ["scan", "--format", "json", str(target)])
    assert plain.exit_code == 0
    assert calls["scan"] == 0
    document = _load(plain.stdout)
    assert document["strict_failure"] is False
    assert "semgrep" not in _executed(document)
    assert ("semgrep", SEMGREPIGNORE_REASON, False) in _skipped(document)
    limitations = document["limitations"]
    assert isinstance(limitations, list)
    assert limitations.count(SEMGREPIGNORE_REASON) == 1
    strict = runner.invoke(app, ["scan", "--strict-tools", "--format", "json", str(target)])
    assert strict.exit_code == 2
    assert calls["scan"] == 0
    failed = _load(strict.stdout)
    assert failed["strict_failure"] is True
    assert "semgrep" not in _executed(failed)
    assert ("semgrep", SEMGREPIGNORE_REASON, False) in _skipped(failed)
    strict_limits = failed["limitations"]
    assert isinstance(strict_limits, list)
    assert strict_limits.count(SEMGREPIGNORE_REASON) == 1


def test_failed_scanner_skip_exits_2_only_when_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def probe(self: object, ctx: object) -> ProbeResult:
        del self, ctx
        return ProbeResult(True, "semgrep 1.2.3", None)

    def scan(self: object, ctx: object, target: object) -> ScanPluginResult:
        del self, ctx, target
        return ScanPluginResult(
            findings=(),
            skips=(ScannerSkip("semgrep", NON_JSON_REASON, True),),
        )

    monkeypatch.setattr("sentinel.scanners.semgrep.SemgrepScanner.probe", probe)
    monkeypatch.setattr("sentinel.scanners.semgrep.SemgrepScanner.scan", scan)
    target = tmp_path / "tree"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    plain = runner.invoke(app, ["scan", "--format", "json", str(target)])
    assert plain.exit_code == 0
    document = _load(plain.stdout)
    assert document["strict_failure"] is False
    assert ("semgrep", NON_JSON_REASON, True) in _skipped(document)
    strict = runner.invoke(app, ["scan", "--strict-tools", "--format", "json", str(target)])
    assert strict.exit_code == 2
    failed = _load(strict.stdout)
    assert failed["strict_failure"] is True
    assert ("semgrep", NON_JSON_REASON, True) in _skipped(failed)


def test_dynamic_modes_stay_refused_when_strict_tools_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _block_network(monkeypatch)
    _block_scan(monkeypatch)
    dynamic = runner.invoke(app, ["scan", "--dynamic", "--strict-tools", str(tmp_path)])
    assert dynamic.exit_code == 4
    assert AUTH in dynamic.stderr
    scan_all = runner.invoke(
        app,
        ["scan", "--all", "--authorized", "--strict-tools", str(tmp_path)],
    )
    assert scan_all.exit_code == 1
    assert DYNAMIC_UNAVAILABLE in scan_all.stderr
