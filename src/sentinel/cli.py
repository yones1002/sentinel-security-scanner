"""Sentinel command line.

Static scans call the engine and the registered renderers. Dynamic mode,
and URL mode stop here, before any socket. ``--history`` stores the
finished scan. ``report --scan-id`` reads that scan back.
"""

from __future__ import annotations

import ipaddress
import json
import os
import stat
import tempfile
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer
from typer import _click

from sentinel import __version__
from sentinel.config import load_scan_config
from sentinel.detect import apply_external_components, detect
from sentinel.engine import run_scan
from sentinel.errors import AuthorizationError, ExitCode, ScanFailure, UsageError
from sentinel.fs import UTF8_PATH_LIMITATION, UTF8_ROOT_ERROR, is_utf8_path
from sentinel.history.compare import compare_reports, comparison_limitations
from sentinel.history.store import (
    HISTORY_FILE_SUFFIXES,
    default_history_path,
    list_history,
    open_history,
    preview_prune,
)
from sentinel.models import Finding, ScanReport
from sentinel.protocols import ReportRenderer, ScanContext, ScanMode
from sentinel.registry import builtin_scanners, renderers
from sentinel.sandbox.unavailable import DYNAMIC_UNAVAILABLE, UnavailableDynamicRuntime

# Vendored Click uses exit 2 for a bad flag. This CLI maps that mistake to exit 1.
_click.exceptions.UsageError.exit_code = 1

app = typer.Typer(
    name="sentinel",
    help="Defensive scanner for projects you own.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
)
plugins_app = typer.Typer(
    name="plugins",
    help="Show the scanners this build can run.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
)
history_app = typer.Typer(
    name="history",
    help="List or prune stored scans.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
)
app.add_typer(plugins_app, name="plugins")
app.add_typer(history_app, name="history")

_FORMATS = frozenset({"json", "markdown", "html"})
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")
_DEFAULT_ALLOW_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_NESTED_PREFIXES = (
    "unreadable directory: ",
    "permission denied: ",
    "refused directory inode mismatch: ",
    "directory listing refused, no confined descriptor: ",
)
_AUTH_REQUIRED = (
    "dynamic scanning requires --authorized; "
    "refusing before any network or container operation"
)
_URL_USERINFO = "URL must not contain a backslash or userinfo"
_URL_SCHEME = "URL scheme must be http or https"
_URL_HOSTNAME = "URL hostname is missing or has a trailing dot"


def parse_scan_url(raw: str, allow_hosts: frozenset[str] | set[str]) -> str:
    """Return the normalized host. Raise before any name lookup.

    A malformed URL is ``UsageError``. A host outside ``allow_hosts`` is
    ``AuthorizationError``. This function does not open a socket.
    """

    host = _url_host(raw)
    allowed = {_normalize_host(item) for item in allow_hosts}
    if host not in allowed:
        raise AuthorizationError(
            f"host {host} is not on the allowlist; refusing before any network operation"
        )
    return host


@app.callback()
def main() -> None:
    """Defensive scanner for projects you own."""


@app.command(name="version")
def version_command() -> None:
    """Print the Sentinel package version."""
    typer.echo(__version__)


@app.command(name="detect")
def detect_command(
    path: Annotated[Path, typer.Argument(help="Directory to inspect.")],
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Print detected components. This command does not scan for findings."""
    _finish(lambda: _detect(path, config))


@plugins_app.command(name="list")
def plugins_list_command() -> None:
    """Print the registered scanners and their probe results."""
    _finish(_plugins)


@app.command(name="scan")
def scan_command(
    path: Annotated[Path | None, typer.Argument(help="Directory to scan.")] = None,
    static: Annotated[bool, typer.Option("--static")] = False,
    dynamic: Annotated[bool, typer.Option("--dynamic")] = False,
    scan_all: Annotated[bool, typer.Option("--all")] = False,
    url: Annotated[str | None, typer.Option("--url")] = None,
    report_format: Annotated[str, typer.Option("--format")] = "markdown",
    output: Annotated[Path | None, typer.Option("--output")] = None,
    fail_on: Annotated[str, typer.Option("--fail-on")] = "none",
    strict_tools: Annotated[bool, typer.Option("--strict-tools")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
    semgrep_config: Annotated[
        Path | None, typer.Option("--semgrep-config", help="Operator-owned local rules file."),
    ] = None,
    osv_offline_db: Annotated[
        Path | None, typer.Option("--osv-offline-db", help="Operator-owned OSV database cache."),
    ] = None,
    history: Annotated[bool, typer.Option("--history")] = False,
    compare: Annotated[str | None, typer.Option("--compare")] = None,
    authorized: Annotated[bool, typer.Option("--authorized")] = False,
    allow_host: Annotated[list[str] | None, typer.Option("--allow-host")] = None,
) -> None:
    """Scan a tree you own. This build runs static mode only."""
    _finish(
        lambda: _scan(
            path,
            static=static,
            dynamic=dynamic,
            scan_all=scan_all,
            url=url,
            report_format=report_format,
            output=output,
            fail_on=fail_on,
            strict_tools=strict_tools,
            config=config,
            semgrep_config=semgrep_config,
            osv_offline_db=osv_offline_db,
            history=history,
            compare=compare,
            authorized=authorized,
            allow_host=allow_host,
        )
    )


@app.command(name="report")
def report_command(
    scan_id: Annotated[str | None, typer.Option("--scan-id")] = None,
    report_format: Annotated[str, typer.Option("--format")] = "markdown",
    output: Annotated[Path | None, typer.Option("--output")] = None,
    compare: Annotated[str | None, typer.Option("--compare")] = None,
) -> None:
    """Print one stored scan."""
    _finish(
        lambda: _show_report(
            scan_id,
            report_format=report_format,
            output=output,
            compare=compare,
        )
    )


@history_app.command(name="list")
def history_list_command(
    report_format: Annotated[str, typer.Option("--format", help="Output format: tsv or json.")] = "tsv",
    limit: Annotated[int | None, typer.Option("--limit", min=1, help="Show at most N scans.")] = None,
) -> None:
    """List stored scans, newest first."""
    _finish(lambda: _list_history(report_format=report_format, limit=limit))


@history_app.command(name="prune")
def history_prune_command(
    older_than: Annotated[int, typer.Option("--older-than", min=1)],
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Count only; do not delete.")] = False,
) -> None:
    """Delete scans strictly older than the given number of days."""
    _finish(lambda: _prune_history(older_than, dry_run=dry_run))


def _list_history(*, report_format: str, limit: int | None) -> int:
    if report_format not in {"tsv", "json"}:
        raise UsageError(f"unknown history format: {report_format}; use tsv or json")
    scans = list_history()
    if limit is not None:
        scans = scans[:limit]
    if report_format == "json":
        rows = [
            {
                "scan_id": scan.scan_id,
                "started_at": scan.started_at.isoformat(),
                "target": scan.target,
                "finding_count": scan.finding_count,
            }
            for scan in scans
        ]
        typer.echo(json.dumps(rows, ensure_ascii=False))
        return 0
    typer.echo("scan_id\tstarted_at\ttarget\tfinding_count")
    for scan in scans:
        target = json.dumps(scan.target, ensure_ascii=False)
        typer.echo(f"{scan.scan_id}\t{scan.started_at.isoformat()}\t{target}\t{scan.finding_count}")
    return 0


def _prune_history(older_than: int, *, dry_run: bool) -> int:
    if dry_run:
        typer.echo(f"Would prune {preview_prune(older_than)} scan(s).")
        return 0
    count = open_history(create=False).prune(older_than)
    typer.echo(f"Pruned {count} scan(s).")
    return 0


def _finish(action: Callable[[], int]) -> None:
    try:
        code = action()
    except UsageError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(int(ExitCode.USAGE)) from exc
    except AuthorizationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(int(ExitCode.AUTHORIZATION)) from exc
    except ScanFailure as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(int(ExitCode.SCAN_FAILURE)) from exc
    raise typer.Exit(int(code))


def _refuse(message: str) -> int:
    raise UsageError(message)


def _detect(path: Path, config: Path | None) -> int:
    if not is_utf8_path(str(path.resolve())):
        raise UsageError(UTF8_ROOT_ERROR)
    loaded = load_scan_config(config, target=path, attested=False)
    found = detect(path, loaded.config.detect)
    components = apply_external_components(found.components, loaded.config.component_overrides)
    lines = ["component_id\tkind\tlanguages\tframeworks\tevidence"]
    for component in components:
        lines.append(
            "\t".join(
                (
                    component.component_id,
                    component.kind.value,
                    _joined(component.languages),
                    _joined(component.frameworks),
                    _joined(component.evidence),
                )
            )
        )
    typer.echo("\n".join(lines))
    if UTF8_PATH_LIMITATION in found.limitations:
        typer.echo(UTF8_PATH_LIMITATION, err=True)
    if found.nested_unreadable:
        return int(ExitCode.SCAN_FAILURE)
    return int(ExitCode.SUCCESS)


def _plugins() -> int:
    loaded = load_scan_config(None, target=None, attested=False)
    context = ScanContext(
        scan_id=str(uuid.uuid4()),
        mode=ScanMode.STATIC,
        target=None,
        url=None,
        url_host=None,
        pinned_address=None,
        started_at=datetime.now(UTC),
        components=(),
        config=loaded.config,
        authorization=loaded.authorization,
        work_dir=Path("."),
    )
    lines = ["name\tversion\trule_pack_version\tmodes\tscope\tprobe"]
    for scanner in builtin_scanners():
        probe = scanner.probe(context)
        pack = scanner.rule_pack_version or ""
        modes = ",".join(sorted(scanner.modes))
        lines.append(
            "\t".join(
                (
                    scanner.name,
                    scanner.version,
                    pack,
                    modes,
                    scanner.scope.value,
                    _probe_cell(probe.available, probe.failed, probe.reason),
                )
            )
        )
    typer.echo("\n".join(lines))
    return int(ExitCode.SUCCESS)


def _local_semgrep_rules(config: Path | None, target: Path | None) -> Path | None:
    if config is None:
        return None
    try:
        rules = config.resolve()
        regular = rules.is_file() and os.access(rules, os.R_OK)
    except (OSError, RuntimeError) as exc:
        raise UsageError("--semgrep-config requires a readable local rules file") from exc
    if not regular:
        raise UsageError("--semgrep-config requires a readable local rules file")
    if target is not None and rules.is_relative_to(target):
        raise UsageError("--semgrep-config must be a local rules file outside the scan target")
    return rules


def _local_osv_cache(cache: Path | None, target: Path | None) -> Path | None:
    if cache is None:
        return None
    try:
        location = cache.resolve()
        readable = location.is_dir() and os.access(location, os.R_OK | os.X_OK)
    except (OSError, RuntimeError) as exc:
        raise UsageError("--osv-offline-db requires a readable local directory") from exc
    if not readable:
        raise UsageError("--osv-offline-db requires a readable local directory")
    if target is not None and location.is_relative_to(target):
        raise UsageError("--osv-offline-db must be outside the scan target")
    return location


def _scan(
    path: Path | None,
    *,
    static: bool,
    dynamic: bool,
    scan_all: bool,
    url: str | None,
    report_format: str,
    output: Path | None,
    fail_on: str,
    strict_tools: bool,
    config: Path | None,
    semgrep_config: Path | None,
    osv_offline_db: Path | None,
    history: bool,
    compare: str | None,
    authorized: bool,
    allow_host: list[str] | None,
) -> int:
    chosen = [
        name
        for name, flag in (("--static", static), ("--dynamic", dynamic), ("--all", scan_all))
        if flag
    ]
    if len(chosen) > 1:
        raise UsageError("choose one of --static, --dynamic, or --all")
    if path is not None and url is not None:
        raise UsageError("pass a path or --url, not both")
    if path is None and url is None:
        raise UsageError("a path or --url is required")
    if url is not None and static:
        raise UsageError("URL mode cannot be combined with --static")
    if report_format not in _FORMATS:
        raise UsageError(f"unknown format: {report_format}")
    if path is not None:
        if not path.is_dir():
            raise UsageError("path does not exist or is not a directory")
        path = path.resolve()
        if not is_utf8_path(str(path)):
            raise UsageError(UTF8_ROOT_ERROR)
    rule_file = _local_semgrep_rules(semgrep_config, path)
    loaded = load_scan_config(
        config,
        target=path,
        semgrep_config=rule_file,
        osv_offline_db=_local_osv_cache(osv_offline_db, path),
        attested=authorized,
        fail_on=fail_on,
        strict_tools=strict_tools,
        history=history,
    )
    dynamic_request = dynamic or scan_all or url is not None
    if dynamic_request:
        _refuse_dynamic(url, authorized=authorized, allow_host=allow_host)
    renderer = _select_renderer(report_format)
    if path is None:
        raise UsageError("a path or --url is required")
    # Resolve the baseline before starting any scanners or creating history.
    # Keep this snapshot even if another process prunes it during the scan.
    baseline = open_history(create=False).load(compare) if compare is not None else None
    history_store = open_history() if history else None
    with tempfile.TemporaryDirectory(prefix="sentinel-work-") as work:
        context = ScanContext(
            scan_id=str(uuid.uuid4()),
            mode=ScanMode.STATIC,
            target=path,
            url=None,
            url_host=None,
            pinned_address=None,
            started_at=datetime.now(UTC),
            components=(),
            config=loaded.config,
            authorization=loaded.authorization,
            work_dir=Path(work),
        )
        report = run_scan(
            context,
            builtin_scanners(),
            dynamic=UnavailableDynamicRuntime(),
            store=history_store,
            extra_limitations=loaded.limitations,
        )
        if baseline is not None:
            report = _with_comparison(baseline, report)
        _write_report(renderer.render(report), output)
    if _nested_unreadable(report.limitations):
        return int(ExitCode.SCAN_FAILURE)
    if report.strict_failure:
        return int(ExitCode.SCAN_FAILURE)
    if _meets_threshold(report.findings, fail_on):
        return int(ExitCode.THRESHOLD)
    return int(ExitCode.SUCCESS)


def _show_report(
    scan_id: str | None,
    *,
    report_format: str,
    output: Path | None,
    compare: str | None,
) -> int:
    if scan_id is None:
        raise UsageError("--scan-id is required")
    if report_format not in _FORMATS:
        raise UsageError(f"unknown format: {report_format}")
    renderer = _select_renderer(report_format)
    history_store = open_history(create=False)
    report = history_store.load(scan_id)
    if compare is not None:
        report = _with_comparison(history_store.load(compare), report)
    _write_report(renderer.render(report), output)
    return int(ExitCode.SUCCESS)


def _write_report(rendered: str, output: Path | None) -> None:
    if output is None:
        typer.echo(rendered, nl=False)
        return
    temporary: Path | None = None
    try:
        # Keep the final component unfollowed. Use the same resolved parent for
        # the safety checks, temporary file, and atomic replacement.
        destination = output.parent.resolve() / output.name
        try:
            mode = destination.lstat().st_mode
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(mode):
                raise ScanFailure(f"could not write report to {output}: not a regular file")
        history = default_history_path()
        # SQLite can use these sibling files during recovery or migration.
        for base in (history.parent.resolve() / history.name, history.resolve()):
            if destination.parent == base.parent and destination.name in {
                base.name + suffix for suffix in HISTORY_FILE_SUFFIXES
            }:
                raise ScanFailure(f"could not write report to {output}: reserved history database")
        # A failed write leaves an existing report intact.
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=destination.parent,
            prefix=".sentinel-report-", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        temporary = None
    except OSError as exc:
        raise ScanFailure(f"could not write report to {output}: {exc.strerror}") from exc
    except (UnicodeError, RuntimeError) as exc:
        raise ScanFailure(f"could not write report to {output}: {exc}") from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def _refuse_dynamic(url: str | None, *, authorized: bool, allow_host: list[str] | None) -> None:
    """Refuse before ``run_scan``. A bad host wins over a missing attestation.

    Malformed URLs raise ``UsageError`` from ``parse_scan_url`` and stay exit 1.
    """

    if url is not None:
        hosts = set(_DEFAULT_ALLOW_HOSTS)
        hosts.update(allow_host or ())
        parse_scan_url(url, hosts)
    if not authorized:
        raise AuthorizationError(_AUTH_REQUIRED)
    raise UsageError(DYNAMIC_UNAVAILABLE)


def _select_renderer(report_format: str) -> ReportRenderer:
    if report_format == "html":
        from sentinel.reports.html_report import HtmlReportRenderer

        renderer = HtmlReportRenderer()
        renderer.prepare()
        return renderer
    for renderer in renderers():
        if renderer.format_id == report_format:
            return renderer
    raise UsageError(f"unknown format: {report_format}")


def _with_comparison(baseline: ScanReport, current: ScanReport) -> ScanReport:
    return current.model_copy(
        update={
            "comparison": compare_reports(baseline, current),
            "limitations": [
                *current.limitations,
                *(note for note in comparison_limitations(baseline, current)
                  if note not in current.limitations),
            ],
        }
    )


def _meets_threshold(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    ceiling = _SEVERITY_ORDER.index(fail_on)
    return any(_SEVERITY_ORDER.index(finding.severity.value) <= ceiling for finding in findings)


def _nested_unreadable(limitations: list[str]) -> bool:
    return any(item.startswith(_NESTED_PREFIXES) for item in limitations)


def _joined(values: tuple[object, ...] | list[object]) -> str:
    cells: list[str] = []
    for item in values:
        value = getattr(item, "value", item)
        cells.append(str(value))
    return ",".join(cells)


def _probe_cell(available: bool, failed: bool, reason: str | None) -> str:
    if available:
        return "available"
    kind = "failed" if failed else "missing"
    return f"{kind}: {reason}"


def _url_host(raw: str) -> str:
    if "\\" in raw:
        raise UsageError(_URL_USERINFO)
    marker = "://"
    start = raw.find(marker)
    if start != -1:
        rest = raw[start + len(marker) :]
        slash = rest.find("/")
        authority = rest if slash == -1 else rest[:slash]
        if "@" in authority:
            raise UsageError(_URL_USERINFO)
    parts = urlsplit(raw)
    if parts.scheme not in {"http", "https"}:
        raise UsageError(_URL_SCHEME)
    hostname = parts.hostname
    if hostname is None or hostname == "" or hostname.endswith("."):
        raise UsageError(_URL_HOSTNAME)
    return _normalize_host(hostname)


def _normalize_host(hostname: str) -> str:
    try:
        return ipaddress.ip_address(hostname).compressed
    except ValueError:
        try:
            return hostname.encode("idna").decode("ascii").casefold()
        except UnicodeError as exc:
            raise UsageError(_URL_HOSTNAME) from exc
