"""Verify the static CLI from a wheel and sdist, never from a checkout import."""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import venv
import zipfile
from datetime import datetime
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_ASSETS = ("reports/templates/report.html.j2", "sandbox/images.toml")
_FIXTURE_MARKER = "fixture-only-value-not-for-report-output"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _single(directory: Path, pattern: str) -> Path:
    found = sorted(directory.glob(pattern))
    _require(len(found) == 1, f"expected one {pattern} in {directory}, found {len(found)}")
    return found[0]


def _check_assets(wheel: Path, sdist: Path) -> None:
    with zipfile.ZipFile(wheel) as built, tarfile.open(sdist, "r:gz") as source:
        members = source.getmembers()
        for relative in _ASSETS:
            expected = (_ROOT / "src" / "sentinel" / relative).read_bytes()
            member = "sentinel/" + relative
            _require(member in built.namelist(), f"wheel is missing {member}")
            _require(built.read(member) == expected, f"wheel changed {member}")
            matches = [
                item for item in members
                if item.isfile() and item.name.endswith("/src/" + member)
            ]
            _require(len(matches) == 1, f"sdist must contain exactly one {member}")
            stream = source.extractfile(matches[0])
            _require(stream is not None, f"sdist {member} is not readable")
            if stream is not None:
                with stream:
                    _require(stream.read() == expected, f"sdist changed {member}")
        _require(
            any(name.endswith(".dist-info/licenses/LICENSE") for name in built.namelist()),
            "wheel is missing its license",
        )
        _require(
            any(item.isfile() and item.name.endswith("/LICENSE") for item in members),
            "sdist is missing its license",
        )


def _run(
    *args: str | Path,
    cwd: Path,
    env: dict[str, str],
    expected_status: int = 0,
    stderr_contains: str | None = None,
) -> str:
    result = subprocess.run(
        args, cwd=cwd, env=env, capture_output=True, text=True, timeout=180, check=False,
    )
    _require(
        result.returncode == expected_status,
        f"{args[0]} {list(args[1:])} exited {result.returncode}, expected {expected_status}\n"
        f"{result.stdout}\n{result.stderr}",
    )
    if stderr_contains is not None:
        _require(stderr_contains in result.stderr, f"missing diagnostic: {result.stderr}")
    return result.stdout


def _check_installed(archive: Path, workspace: Path) -> None:
    workspace.mkdir()
    fixture = workspace / "fixture"
    fixture.mkdir()
    (fixture / ".env").write_text(_FIXTURE_MARKER + "\n", encoding="utf-8")
    (fixture / "go.mod").write_text("module example.invalid/fixture\n\ngo 1.22\n", encoding="utf-8")
    env = dict(os.environ)
    for variable in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"):
        env.pop(variable, None)
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["XDG_DATA_HOME"] = str(workspace / "history")
    environment = workspace / "venv"
    venv.EnvBuilder(with_pip=True).create(environment)
    executable_dir = environment / ("Scripts" if os.name == "nt" else "bin")
    python = executable_dir / ("python.exe" if os.name == "nt" else "python")
    cli = executable_dir / ("sentinel.exe" if os.name == "nt" else "sentinel")
    install = (python, "-I", "-m", "pip", "install")
    _run(*install, archive, cwd=workspace, env=env)
    _run(python, "-I", "-m", "pip", "check", cwd=workspace, env=env)

    # The smoke scan must not pick up optional binaries from the CI host.
    binless = workspace / "no-scanners"
    binless.mkdir()
    scan_env = {**env, "PATH": str(binless)}
    version = _run(cli, "version", cwd=workspace, env=scan_env)
    installed_version = _run(python, "-I", "-m", "sentinel", "version", cwd=workspace, env=scan_env)
    _require(bool(version.strip()) and version == installed_version, "entry point versions differ")
    _run(
        python, "-I", "-c",
        "import sys; from importlib.util import find_spec; from pathlib import Path; "
        "import sentinel; "
        "from sentinel.sandbox.docker_runner import image_references; "
        "assert Path(sentinel.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()); "
        "assert set(image_references()) == {'python', 'php', 'node'}; "
        "assert find_spec('jinja2') is None, 'base install unexpectedly includes Jinja2'; "
        "assert find_spec('docker') is None, 'base install unexpectedly includes Docker SDK'",
        cwd=workspace,
        env=scan_env,
    )

    json_path = workspace / "report.json"
    html_path = workspace / "report.html"
    base = (cli, "scan", str(fixture))
    db = Path(scan_env["XDG_DATA_HOME"]) / "sentinel" / "history.db"
    _run(
        *base, "--history", "--format", "html", "--output", html_path,
        cwd=workspace, env=scan_env, expected_status=1, stderr_contains="install sentinel[html]",
    )
    _require(not html_path.exists() and not db.exists(), "failed HTML request left files behind")
    _run(
        *base, "--history", "--compare", "missing-baseline", "--output", json_path,
        cwd=workspace, env=scan_env, expected_status=1,
        stderr_contains="unknown scan_id: missing-baseline",
    )
    _require(not json_path.exists() and not db.exists(), "invalid comparison left files behind")

    markdown = _run(*base, cwd=workspace, env=scan_env)
    _require("# Sentinel scan" in markdown and ".env" in markdown, "base Markdown scan failed")
    _require(not db.exists(), "default scan created history")
    _run(*base, "--history", "--format", "json", "--output", json_path, cwd=workspace, env=scan_env)
    json_text = json_path.read_text(encoding="utf-8")
    report = json.loads(json_text)
    _require(
        any(row["location"]["path"] == ".env" for row in report["findings"]),
        "installed static scanner did not report the fixture's .env filename",
    )
    # Upgrade the same installation with only the HTML extra, then verify HTML and comparison.
    _run(*install, f"{archive}[html]", cwd=workspace, env=env)
    _run(python, "-I", "-m", "pip", "check", cwd=workspace, env=env)
    _run(*base, "--format", "html", "--output", html_path, cwd=workspace, env=scan_env)
    html_text = html_path.read_text(encoding="utf-8")
    _require(html_text.startswith("<!DOCTYPE html>"), "installed HTML renderer did not render HTML")
    _require(
        _FIXTURE_MARKER not in markdown + json_text + html_text,
        "fixture contents leaked into a report",
    )

    (fixture / ".env").unlink()
    comparison_path = workspace / "comparison.html"
    _run(
        *base, "--compare", report["scan_id"], "--format", "html", "--output", comparison_path,
        cwd=workspace, env=scan_env,
    )
    comparison = comparison_path.read_text(encoding="utf-8")
    fingerprint = next(
        row["fingerprint"] for row in report["findings"] if row["location"]["path"] == ".env"
    )
    _require(
        all(item in comparison for item in (
            '<section id="comparison">', f'Baseline: {report["scan_id"]}',
            "Resolved (1)", "Resolved finding details", fingerprint,
        )),
        "installed HTML renderer did not show the resolved fixture finding",
    )
    _require(_FIXTURE_MARKER not in comparison, "fixture contents leaked into comparison")

    history = _run(cli, "history", "list", cwd=workspace, env=scan_env)
    db_bytes = db.read_bytes()
    history_json = json.loads(_run(
        cli, "history", "list", "--format", "json", "--limit", "1",
        cwd=workspace, env=scan_env,
    ))
    _require(
        len(history_json) == 1
        and history_json[0]["scan_id"] == report["scan_id"]
        and history_json[0]["target"] == report["target"]
        and history_json[0]["finding_count"] == len(report["findings"])
        and datetime.fromisoformat(history_json[0]["started_at"])
        == datetime.fromisoformat(report["started_at"]),
        "JSON history does not contain exactly the saved scan",
    )
    _require(db.read_bytes() == db_bytes, "JSON history listing changed the database")
    preview = _run(
        cli, "history", "prune", "--older-than", "30", "--dry-run",
        cwd=workspace, env=scan_env,
    )
    _require(report["scan_id"] in history, "history does not contain the scan")
    _require(preview.strip() == "Would prune 0 scan(s).", "unexpected history preview")
    _require(db.read_bytes() == db_bytes, "history preview changed the database")
    if os.name == "posix":
        for path in (json_path, html_path, comparison_path, db):
            _require(stat.S_IMODE(path.stat().st_mode) == 0o600, f"{path.name} is not private")

    print(f"PASS: {archive.name}; package data, base install, HTML extra, comparison and history", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path, help="directory containing one wheel and one sdist")
    directory = parser.parse_args().dist.resolve()
    wheel, sdist = (_single(directory, pattern) for pattern in ("*.whl", "*.tar.gz"))
    _check_assets(wheel, sdist)
    with tempfile.TemporaryDirectory(prefix="sentinel-static-distributions-") as directory_name:
        workspace = Path(directory_name)
        _check_installed(wheel, workspace / "wheel")
        _check_installed(sdist, workspace / "sdist")


if __name__ == "__main__":
    main()
