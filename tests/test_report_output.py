"""Report files must be private and an incomplete write must not clobber a report."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from sentinel.cli import _write_report
from sentinel.errors import ScanFailure


def test_replaces_a_report_with_private_permissions(tmp_path: Path) -> None:
    report = tmp_path / "report.html"
    report.write_text("old", encoding="utf-8")
    report.chmod(0o644)
    _write_report("résumé", report)
    assert report.read_text(encoding="utf-8") == "résumé"
    assert stat.S_IMODE(report.stat().st_mode) == 0o600
    assert list(tmp_path.iterdir()) == [report]


def test_failed_update_keeps_existing_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = tmp_path / "report.html"
    report.write_text("keep", encoding="utf-8")

    def fail(_path: Path, _target: Path) -> None:
        raise OSError(28, "no space to finish report")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(ScanFailure, match="could not write report"):
        _write_report("discard", report)
    assert report.read_text(encoding="utf-8") == "keep"
    assert list(tmp_path.iterdir()) == [report]


def test_never_follows_a_report_output_symlink(tmp_path: Path) -> None:
    target = tmp_path / "keep.txt"
    target.write_text("keep", encoding="utf-8")
    output = tmp_path / "report.html"
    output.symlink_to(target)
    with pytest.raises(ScanFailure, match="not a regular file"):
        _write_report("discard", output)
    assert output.is_symlink()
    assert target.read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize(
    "suffix", ["", ".next", "-journal", "-wal", "-shm", ".next-journal", ".prepare-lock"],
)
def test_reports_do_not_replace_history_database_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    history_dir = tmp_path / "xdg" / "sentinel"
    history_dir.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(history_dir, target_is_directory=True)
    protected = history_dir / f"history.db{suffix}"
    protected.write_text("keep", encoding="utf-8")
    with pytest.raises(ScanFailure, match="reserved history database"):
        _write_report("discard", alias / protected.name)
    assert protected.read_text(encoding="utf-8") == "keep"


def test_invalid_report_encoding_does_not_replace_an_existing_file(tmp_path: Path) -> None:
    report = tmp_path / "report.txt"
    report.write_text("keep", encoding="utf-8")
    with pytest.raises(ScanFailure, match="could not write report"):
        _write_report("\udcff", report)
    assert report.read_text(encoding="utf-8") == "keep"
    assert list(tmp_path.iterdir()) == [report]
