"""OSV-Scanner adapter. One root process, Sentinel-owned config, no HTTP client.

The binary is ``shutil.which("osv-scanner")``. CI does not need it installed.
``--config`` and a no-follow flag are taken from that binary's
``scan source --help`` text. ``engine.py`` records a scan timeout; this module
does not. The tested binary for this adapter is OSV-Scanner v2.7.1.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
import unicodedata
import uuid
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from sentinel import __version__
from sentinel.config import DetectLimits
from sentinel.engine import remember_group
from sentinel.errors import ScannerError
from sentinel.fingerprint import fingerprint
from sentinel.fs import classify_symlink
from sentinel.models import (
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    Location,
    Severity,
)
from sentinel.protocols import (
    Component,
    ComponentScanTarget,
    ProbeResult,
    ScanContext,
    ScannerScope,
    ScannerSkip,
    ScanPluginResult,
)
from sentinel.recommendations import fallback_remediation
from sentinel.redact import redact_snippet
from sentinel.scanners.semgrep import relativize_reported_path, tool_env

NOT_FOUND_REASON = "osv-scanner not found on PATH"
VERSION_FAILED_REASON = "osv-scanner version check failed"
NON_JSON_REASON = "osv-scanner returned non-JSON output"
TOML_REASON = "osv-scanner.toml present and this binary has no --config override"
NO_CONFIG_REASON = "osv-scanner binary has no --config override"
NOFOLLOW_REASON = (
    "tree contains a symlink that resolves outside the target "
    "and this osv-scanner build has no no-follow flag"
)
DATABASE_FALLBACK_REASON = "osv-scanner database could not be reached"
OFFLINE_UNSUPPORTED_REASON = "installed osv-scanner does not support full --offline mode"
OFFLINE_LIMITATION = "osv-scanner used the operator's local database; results depend on its freshness"
_OFFLINE_DB_ENV = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
MISSING_PATH_REASON = "osv result dropped, missing source path"
MISSING_PACKAGE_REASON = "osv result dropped, missing package coordinate"
MISSING_ID_REASON = "osv result dropped, missing advisory id"
INVALID_RESULT_REASON = "osv result dropped, invalid result"
NO_SCORE_SENTENCE = "The advisory had no numeric score."
REACHABILITY_NOTE = "Reachability was not assessed."
OVERRIDE_COMMENT = "# sentinel-owned override; no IgnoredVulns and no PackageOverrides"

_PROBE_TIMEOUT_S = 30
_MAX_DEPTH = 8
_REASON_LIMIT = 300
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]+$")
_LABELS = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}
# Local database-load sentences from the pinned v2.7.1 dependency.
# A data-source plugin name is not a database failure by itself.
_DATABASE_PHRASES = (
    "unable to fetch OSV database",
    "could not load db for ",
    "could not read OSV database archive",
    "could not retrieve OSV database archive",
    "no offline version of the OSV database is available",
)
_SKIP_DIRECTORY_NAMES = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "venv",
        ".venv",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".tox",
        ".eggs",
    }
)
_TOML_NAME = "osv-scanner.toml"


@dataclass(frozen=True)
class _Plan:
    """What probe decided. ``scan`` launches only when ``available`` is true."""

    available: bool
    failed: bool
    reason: str | None
    tool_version: str | None = None
    binary: str | None = None
    nofollow: str | None = None


class OsvScanner:
    """One OSV-Scanner process for the scan root. Scope is ``ROOT``."""

    name = "osv"
    version = __version__
    rule_pack_version: str | None = None
    timeout_s = 300
    modes = frozenset({"static"})
    scope = ScannerScope.ROOT

    def probe(self, ctx: ScanContext) -> ProbeResult:
        plan = self._plan(ctx)
        return ProbeResult(plan.available, plan.tool_version, plan.reason, failed=plan.failed)

    def supports(self, component: Component) -> bool:
        del component
        return True

    def scan(self, ctx: ScanContext, target: ComponentScanTarget) -> ScanPluginResult:
        del target
        plan = self._plan(ctx)
        if not plan.available or plan.binary is None or ctx.target is None:
            reason = plan.reason or NOT_FOUND_REASON
            return ScanPluginResult(
                findings=(),
                skips=(ScannerSkip(self.name, reason, plan.failed),),
            )
        try:
            override = _write_override(ctx.work_dir)
            argv = [
                plan.binary,
                "scan",
                "source",
                "-r",
                str(ctx.target),
                "--format",
                "json",
                "--config",
                str(override),
            ]
            if ctx.config.osv_offline_db is not None:
                argv.append("--offline")
            if plan.nofollow is not None:
                argv.append(plan.nofollow)
            completed = _spawn(argv, ctx, timeout=self.timeout_s)
        except OSError as exc:
            raise ScannerError("osv-scanner could not be started") from exc
        database_reason = _database_reason(completed.stderr)
        if database_reason is not None:
            return ScanPluginResult(
                findings=(),
                skips=(ScannerSkip(self.name, database_reason, True),),
            )
        parsed = _parse_document(completed.stdout)
        if parsed is None:
            return ScanPluginResult(
                findings=(),
                skips=(ScannerSkip(self.name, NON_JSON_REASON, True),),
            )
        findings, limitations = _findings_from_document(parsed, Path(ctx.target))
        if ctx.config.osv_offline_db is not None:
            limitations.append(OFFLINE_LIMITATION)
        return ScanPluginResult(findings=tuple(findings), limitations=tuple(limitations))

    def _plan(self, ctx: ScanContext) -> _Plan:
        cached = getattr(self, "_cached_plan", None)
        if isinstance(cached, tuple) and cached[0] is ctx:
            plan = cached[1]
            if isinstance(plan, _Plan):
                return plan
        plan = _build_plan(ctx)
        self._cached_plan = (ctx, plan)
        return plan


def _build_plan(ctx: ScanContext) -> _Plan:
    binary = shutil.which("osv-scanner")
    if binary is None:
        return _Plan(False, False, NOT_FOUND_REASON)
    started, version = _tool_version(binary, ctx)
    if not started:
        return _Plan(False, True, VERSION_FAILED_REASON)
    if ctx.target is None:
        return _Plan(True, False, None, tool_version=version, binary=binary)
    entries = _option_entries(_help_text(binary, ctx))
    if ctx.config.osv_offline_db is not None and not any(flag == "--offline" for flag, _ in entries):
        return _Plan(False, False, OFFLINE_UNSUPPORTED_REASON, tool_version=version)
    toml_present, outside = _inspect_tree(Path(ctx.target), ctx.config.detect)
    if not any(token == "--config" for token, _text in entries):
        reason = TOML_REASON if toml_present else NO_CONFIG_REASON
        return _Plan(False, False, reason, tool_version=version)
    nofollow = _nofollow_token(entries)
    if outside and nofollow is None:
        return _Plan(False, False, NOFOLLOW_REASON, tool_version=version)
    return _Plan(
        True,
        False,
        None,
        tool_version=version,
        binary=binary,
        nofollow=nofollow if outside else None,
    )


def _write_override(work_dir: Path) -> Path:
    path = work_dir / _TOML_NAME
    path.write_text(f"{OVERRIDE_COMMENT}\n", encoding="utf-8")
    return path


def _database_reason(stderr: bytes) -> str | None:
    """One redacted stderr line, only for an explicit local-database failure."""

    text = stderr.decode("utf-8", errors="replace")
    for raw in text.splitlines():
        if not any(phrase in raw for phrase in _DATABASE_PHRASES):
            continue
        redacted = redact_snippet(raw.strip(), limit=_REASON_LIMIT)
        if redacted:
            return redacted
        return DATABASE_FALLBACK_REASON
    return None


def _parse_document(stdout: bytes) -> dict[str, object] | None:
    try:
        parsed = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    if not isinstance(parsed.get("results"), list):
        return None
    return parsed


def _findings_from_document(
    document: dict[str, object],
    root: Path,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    limitations: list[str] = []
    results = document.get("results")
    if not isinstance(results, list):
        return findings, limitations
    for result in results:
        if not isinstance(result, dict):
            limitations.append(INVALID_RESULT_REASON)
            continue
        source = result.get("source")
        reported = source.get("path") if isinstance(source, dict) else None
        if not isinstance(reported, str) or reported == "":
            limitations.append(MISSING_PATH_REASON)
            continue
        relative = relativize_reported_path(root, reported)
        if len(relative) > 1024:
            limitations.append(INVALID_RESULT_REASON)
            continue
        packages = result.get("packages")
        if not isinstance(packages, list):
            limitations.append(INVALID_RESULT_REASON)
            continue
        for package in packages:
            _append_package(package, relative, findings, limitations)
    return findings, limitations


def _append_package(
    package: object,
    relative: str,
    findings: list[Finding],
    limitations: list[str],
) -> None:
    if not isinstance(package, dict):
        limitations.append(INVALID_RESULT_REASON)
        return
    coordinate = _coordinate(package.get("package"))
    if coordinate is None:
        limitations.append(MISSING_PACKAGE_REASON)
        return
    ecosystem, name, version = coordinate
    records = _records_by_id(package.get("vulnerabilities"))
    groups = package.get("groups")
    if isinstance(groups, list) and groups:
        for group in groups:
            _append_group(group, records, ecosystem, name, version, relative, findings, limitations)
        return
    vulnerabilities = package.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        return
    for item in vulnerabilities:
        if not isinstance(item, dict):
            limitations.append(INVALID_RESULT_REASON)
            continue
        rule_id = item.get("id")
        if not isinstance(rule_id, str) or rule_id.strip() == "" or len(rule_id) > 200:
            limitations.append(MISSING_ID_REASON)
            continue
        cve = rule_id if _CVE.fullmatch(rule_id) else None
        _append_finding(
            rule_id=rule_id,
            other_ids=(),
            cve=cve,
            record=item,
            related=(item,),
            ecosystem=ecosystem,
            name=name,
            version=version,
            relative=relative,
            findings=findings,
            limitations=limitations,
        )


def _append_group(
    group: object,
    records: dict[str, dict[str, object]],
    ecosystem: str,
    name: str,
    version: str,
    relative: str,
    findings: list[Finding],
    limitations: list[str],
) -> None:
    if not isinstance(group, dict):
        limitations.append(INVALID_RESULT_REASON)
        return
    ids = _group_ids(group.get("ids"))
    if ids is None:
        limitations.append(MISSING_ID_REASON)
        return
    rule_id = ids[0]
    if len(rule_id) > 200:
        limitations.append(MISSING_ID_REASON)
        return
    cve = next((item for item in ids if _CVE.fullmatch(item)), None)
    related = tuple(records[item] for item in ids if item in records)
    _append_finding(
        rule_id=rule_id,
        other_ids=tuple(ids[1:]),
        cve=cve,
        record=records.get(rule_id),
        related=related,
        ecosystem=ecosystem,
        name=name,
        version=version,
        relative=relative,
        findings=findings,
        limitations=limitations,
    )


def _append_finding(
    *,
    rule_id: str,
    other_ids: tuple[str, ...],
    cve: str | None,
    record: dict[str, object] | None,
    related: tuple[dict[str, object], ...],
    ecosystem: str,
    name: str,
    version: str,
    relative: str,
    findings: list[Finding],
    limitations: list[str],
) -> None:
    severity, confidence, scored = _severity(record)
    explanation = _explanation(record, ecosystem, name, version, rule_id, scored=scored)
    summary = _summary(ecosystem, name, version, other_ids)
    try:
        remediation = fallback_remediation(explanation, relative, None, rule_id)
        finding = Finding(
            id=str(uuid.uuid4()),
            fingerprint="ab" * 32,
            title=rule_id,
            severity=severity,
            confidence=confidence,
            kind=FindingKind.CONFIRMED,
            cwe=None,
            cve=cve,
            location=Location(path=relative, line=None, end_line=None),
            explanation=explanation,
            evidence=Evidence(
                scanner="osv",
                scanner_version=__version__,
                rule_pack_version=None,
                summary=summary,
                snippet=None,
                rule_id=rule_id,
            ),
            remediation=remediation,
            references=_references(related),
            scanner="osv",
            scanner_version=__version__,
            false_positive_notes=REACHABILITY_NOTE,
            component_id=".",
        )
    except ValueError:
        limitations.append(INVALID_RESULT_REASON)
        return
    try:
        digest = fingerprint(finding)
    except ValueError:
        findings.append(finding)
        return
    findings.append(finding.model_copy(update={"fingerprint": digest}))


def _coordinate(package: object) -> tuple[str, str, str] | None:
    if not isinstance(package, dict):
        return None
    parts: list[str] = []
    for key in ("ecosystem", "name", "version"):
        value = package.get(key)
        if not isinstance(value, str) or value.strip() == "":
            return None
        parts.append(value.strip())
    ecosystem, name, version = parts
    return ecosystem, name, version


def _records_by_id(vulnerabilities: object) -> dict[str, dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    if not isinstance(vulnerabilities, list):
        return found
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        ident = item.get("id")
        if isinstance(ident, str) and ident not in found:
            found[ident] = item
    return found


def _group_ids(raw: object) -> list[str] | None:
    if not isinstance(raw, list):
        return None
    ids = [item for item in raw if isinstance(item, str) and item.strip() != ""]
    if not ids:
        return None
    return ids


def _summary(ecosystem: str, name: str, version: str, other_ids: tuple[str, ...]) -> str:
    text = f"{ecosystem} {name}@{version}"
    if other_ids:
        text = f"{text}; {', '.join(other_ids)}"
    if len(text) > 500:
        return text[:500]
    return text


def _explanation(
    record: dict[str, object] | None,
    ecosystem: str,
    name: str,
    version: str,
    rule_id: str,
    *,
    scored: bool,
) -> str:
    summary = record.get("summary") if isinstance(record, dict) else None
    if isinstance(summary, str) and summary.strip():
        text = summary.strip()
    else:
        text = f"Package {ecosystem} {name}@{version} is named by {rule_id}."
    if scored:
        return text[:2000]
    note = f" {NO_SCORE_SENTENCE}"
    if len(text) + len(note) > 2000:
        text = text[: 2000 - len(note)]
    return f"{text}{note}"


def _severity(record: dict[str, object] | None) -> tuple[Severity, Confidence, bool]:
    label = _label(record)
    if label is None:
        return Severity.MEDIUM, Confidence.LOW, False
    return _LABELS[label], Confidence.MEDIUM, True


def _label(record: dict[str, object] | None) -> str | None:
    if not isinstance(record, dict):
        return None
    specific = record.get("database_specific")
    if isinstance(specific, dict):
        matched = _exact_label(specific.get("severity"))
        if matched is not None:
            return matched
    entries = record.get("severity")
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("type") != "Ubuntu":
            continue
        matched = _exact_label(entry.get("score"))
        if matched is not None:
            return matched
    return None


def _exact_label(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    label = value.strip().casefold()
    if label in _LABELS:
        return label
    return None


def _references(records: tuple[dict[str, object], ...]) -> list[str]:
    kept: list[str] = []
    seen: set[str] = set()
    for record in records:
        items = record.get("references")
        if not isinstance(items, list):
            continue
        for item in items:
            url = item.get("url") if isinstance(item, dict) else None
            if not isinstance(url, str) or url in seen or len(url) > 500:
                continue
            if not url.startswith("https://") or url.removeprefix("https://") == "" or " " in url:
                continue
            seen.add(url)
            kept.append(url)
            if len(kept) == 20:
                return kept
    return kept


def _tool_version(binary: str, ctx: ScanContext) -> tuple[bool, str | None]:
    try:
        completed = _spawn([binary, "--version"], ctx, timeout=_PROBE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    if completed.returncode != 0:
        return False, None
    text = completed.stdout.decode("utf-8", errors="replace").splitlines()
    if not text or text[0].strip() == "":
        return True, None
    return True, text[0].strip()[:200]


def _help_text(binary: str, ctx: ScanContext) -> str:
    try:
        completed = _spawn(
            [binary, "scan", "source", "--help"],
            ctx,
            timeout=_PROBE_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout.decode("utf-8", errors="replace")


def _spawn(argv: list[str], ctx: ScanContext, *, timeout: int) -> subprocess.CompletedProcess[bytes]:
    """Start one session leader and wait. A timeout kills the group and escapes."""

    env = tool_env(ctx)
    if "--offline" in argv and ctx.config.osv_offline_db is not None:
        env[_OFFLINE_DB_ENV] = str(ctx.config.osv_offline_db)
    process = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ctx.work_dir,
        env=env,
        start_new_session=True,
    )
    remember_group(process.pid)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(process.pid)
        _wait(process)
        raise
    code = process.returncode if process.returncode is not None else 1
    return subprocess.CompletedProcess(argv, code, stdout, stderr)


def _wait(process: subprocess.Popen[bytes]) -> None:
    try:
        process.wait(timeout=5)
    except (subprocess.TimeoutExpired, OSError):
        process.kill()
        process.wait(timeout=5)


def _kill_group(pid: int) -> None:
    """SIGKILL the scanner session. Pid 0, pid 1, and this process are refused."""

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return
    if pid == os.getpid() or pid == os.getpgrp():
        return
    try:
        pgid = os.getpgid(pid)
    except OSError:
        pgid = None
    if pgid is not None and (pgid <= 1 or pgid != pid or pgid == os.getpid() or pgid == os.getpgrp()):
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        return


def _option_entries(help_text: str) -> list[tuple[str, str]]:
    """One entry is the first ``-`` token plus lines indented further."""

    lines = help_text.splitlines()
    entries: list[tuple[str, str]] = []
    index = 0
    while index < len(lines):
        token = _flag_token(lines[index])
        if token is None:
            index += 1
            continue
        indent = _indent(lines[index])
        block = [lines[index]]
        index += 1
        while index < len(lines) and lines[index].strip() != "" and _indent(lines[index]) > indent:
            block.append(lines[index])
            index += 1
        entries.append((token, "\n".join(block)))
    return entries


def _flag_token(line: str) -> str | None:
    parts = line.split()
    if not parts or not parts[0].startswith("-"):
        return None
    return parts[0]


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _nofollow_token(entries: list[tuple[str, str]]) -> str | None:
    for token, text in entries:
        lowered = text.casefold()
        if "symlink" in lowered and "not follow" in lowered:
            return token
    return None


def _inspect_tree(root: Path, limits: DetectLimits) -> tuple[bool, bool]:
    """Return whether ``osv-scanner.toml`` exists and whether a symlink leaves the root.

    Directory symlinks are not descended. File bytes are not read. Depth 8 is
    visited. Its children are not. The same directory names Semgrep skips are
    skipped here so the probe stays inside the detect budget.
    """

    try:
        base = Path(os.path.realpath(root))
    except OSError:
        return False, False
    toml_present = False
    outside = False
    files = 0
    entered = 0
    pending: deque[tuple[Path, str, int]] = deque([(base, "", 0)])
    while pending and files < limits.max_files and entered < limits.max_directories:
        directory, rel, depth = pending.popleft()
        entered += 1
        try:
            iterator = os.scandir(directory)
        except OSError:
            continue
        try:
            for entry in iterator:
                name = entry.name
                if name in {"", ".", ".."}:
                    continue
                try:
                    info = os.lstat(entry.path)
                except OSError:
                    continue
                child = name if rel == "" else f"{rel}/{unicodedata.normalize('NFC', name)}"
                if name == _TOML_NAME:
                    toml_present = True
                if stat.S_ISLNK(info.st_mode):
                    if classify_symlink(base, child) == "outside":
                        outside = True
                    files += 1
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if name in _SKIP_DIRECTORY_NAMES or depth >= _MAX_DEPTH:
                        continue
                    pending.append((directory / name, child, depth + 1))
                    continue
                if stat.S_ISREG(info.st_mode):
                    files += 1
                if files >= limits.max_files:
                    break
        finally:
            iterator.close()
    return toml_present, outside
