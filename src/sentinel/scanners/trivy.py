"""Trivy misconfiguration adapter. One root process, no HTTP client here.

The binary is ``shutil.which("trivy")``. CI does not need it installed.
Disable flags are read from that binary's ``fs --help`` text. The tested
binary is Trivy 0.76.2. A different version does not scan. The argv also
passes ``--skip-check-update``, ``--skip-version-check``, and
``--disable-telemetry``. ``engine.py`` records a scan timeout; this module
does not.
"""

from __future__ import annotations

import json
import os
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
from sentinel.engine import OUTSIDE_TARGET_REASON, remember_group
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
from sentinel.recommendations import PATTERN_DISCLAIMER, fallback_remediation
from sentinel.scanners.semgrep import relativize_reported_path, tool_env

NOT_FOUND_REASON = "trivy not found on PATH"
VERSION_FAILED_REASON = "trivy version check failed"
VERSION_REQUIRED_REASON = "trivy version 0.76.2 required"
JSON_FLAG_REASON = "trivy binary has no JSON format flag"
CONFIG_REASON = "trivy project config present and this binary cannot disable it"
NON_JSON_REASON = "trivy returned non-JSON output"
NOFOLLOW_REASON = (
    "tree contains a symlink that resolves outside the target "
    "and this trivy build has no no-follow flag"
)
BUNDLE_LIMITATION = "trivy checks bundle was not loaded; embedded checks were used"
MISSING_TARGET_REASON = "trivy result has no target path"
LONG_PATH_REASON = "trivy result path exceeds 1024 characters"
MISSING_ID_REASON = "trivy misconfiguration has no rule id"
SEVERITY_REASON = "trivy misconfiguration severity is not recognized"
INVALID_RESULT_REASON = "trivy result dropped, invalid result"
EMPTY_REMEDIATION_REASON = "trivy misconfiguration dropped, empty remediation"

PINNED_VERSION_LINE = "Version: 0.76.2"
_FALLBACK_PHRASE = "Falling back to embedded checks"
_PROBE_TIMEOUT_S = 30
_MAX_DEPTH = 8
_CONFIG_NAME = "trivy.yaml"
_IGNORE_NAME = ".trivyignore"
_SECRET_NAME = "trivy-secret.yaml"
_NETWORK_ARGS = (
    "--skip-check-update",
    "--skip-version-check",
    "--disable-telemetry",
)
_SEVERITY = {
    "CRITICAL": (Severity.CRITICAL, Confidence.MEDIUM),
    "HIGH": (Severity.HIGH, Confidence.MEDIUM),
    "MEDIUM": (Severity.MEDIUM, Confidence.MEDIUM),
    "LOW": (Severity.LOW, Confidence.MEDIUM),
    "UNKNOWN": (Severity.INFORMATIONAL, Confidence.LOW),
}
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


@dataclass(frozen=True)
class _Tree:
    config: bool
    ignore: bool
    secret: bool
    outside: bool


@dataclass(frozen=True)
class _Plan:
    """What probe decided. ``scan`` launches only when ``available`` is true."""

    available: bool
    failed: bool
    reason: str | None
    tool_version: str | None = None
    binary: str | None = None
    format_args: tuple[str, ...] = ()
    disable_args: tuple[str, ...] = ()
    nofollow: str | None = None


class TrivyScanner:
    """One Trivy process for misconfiguration at the scan root."""

    name = "trivy"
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
        argv = [
            plan.binary,
            "fs",
            "--scanners",
            "misconfig",
            *plan.format_args,
            *plan.disable_args,
            *_NETWORK_ARGS,
        ]
        if plan.nofollow is not None:
            argv.append(plan.nofollow)
        argv.append(str(ctx.target))
        try:
            completed = _spawn(argv, ctx, timeout=self.timeout_s)
        except OSError as exc:
            raise ScannerError("trivy could not be started") from exc
        parsed = _parse_document(completed.stdout, exit_code=completed.returncode)
        if parsed is None:
            return ScanPluginResult(
                findings=(),
                skips=(ScannerSkip(self.name, NON_JSON_REASON, True),),
            )
        findings, limitations, force_fail = _findings_from_document(parsed, Path(ctx.target))
        if _bundle_fallback(completed.stderr):
            limitations.append(BUNDLE_LIMITATION)
        if force_fail:
            return ScanPluginResult(
                findings=(),
                skips=(ScannerSkip(self.name, OUTSIDE_TARGET_REASON, True),),
                limitations=tuple(limitations),
            )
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
    binary = shutil.which("trivy")
    if binary is None:
        return _Plan(False, False, NOT_FOUND_REASON)
    started, version = _tool_version(binary, ctx)
    if not started:
        return _Plan(False, True, VERSION_FAILED_REASON)
    if version != PINNED_VERSION_LINE:
        return _Plan(False, True, VERSION_REQUIRED_REASON, tool_version=version)
    if ctx.target is None:
        return _Plan(True, False, None, tool_version=version, binary=binary)
    help_text = _help_text(binary, ctx)
    tree = _inspect_tree(Path(ctx.target), ctx.config.detect)
    config_present = tree.config or _work_config(ctx.work_dir)
    if _disable_blocked(help_text, config_present, tree.ignore, tree.secret):
        return _Plan(False, False, CONFIG_REASON, tool_version=version)
    if not _has_token(help_text, "--format") and not _has_token(help_text, "-f"):
        return _Plan(False, False, JSON_FLAG_REASON, tool_version=version)
    nofollow = _nofollow_token(help_text)
    if tree.outside and nofollow is None:
        return _Plan(False, False, NOFOLLOW_REASON, tool_version=version)
    if _has_token(help_text, "--format"):
        format_args = ("--format", "json")
    else:
        format_args = ("-f", "json")
    disable: list[str] = []
    if _has_token(help_text, "--config"):
        disable.append("--config=")
    if _has_token(help_text, "--ignorefile"):
        disable.append("--ignorefile=")
    if _has_token(help_text, "--secret-config"):
        disable.append("--secret-config=")
    return _Plan(
        True,
        False,
        None,
        tool_version=version,
        binary=binary,
        format_args=format_args,
        disable_args=tuple(disable),
        nofollow=nofollow if tree.outside else None,
    )


def _disable_blocked(
    help_text: str,
    config_present: bool,
    ignore_present: bool,
    secret_present: bool,
) -> bool:
    if config_present and not _has_token(help_text, "--config"):
        return True
    if ignore_present and not _has_token(help_text, "--ignorefile"):
        return True
    return secret_present and not _has_token(help_text, "--secret-config")


def _work_config(work_dir: Path) -> bool:
    try:
        return (work_dir / _CONFIG_NAME).is_file()
    except OSError:
        return False


def _findings_from_document(
    document: dict[str, object],
    root: Path,
) -> tuple[list[Finding], list[str], bool]:
    findings: list[Finding] = []
    limitations: list[str] = []
    force_fail = False
    results = document.get("Results")
    if not isinstance(results, list):
        return findings, limitations, False
    for result in results:
        if not isinstance(result, dict):
            limitations.append(INVALID_RESULT_REASON)
            continue
        blocked, _produced = _one_result(result, root, findings, limitations)
        if blocked:
            force_fail = True
    return findings, limitations, force_fail


def _one_result(
    result: dict[str, object],
    root: Path,
    findings: list[Finding],
    limitations: list[str],
) -> tuple[bool, int]:
    raw = result.get("Misconfigurations")
    if raw is None:
        return False, 0
    if not isinstance(raw, list):
        limitations.append(INVALID_RESULT_REASON)
        return False, 0
    if not raw:
        return False, 0
    reported = result.get("Target")
    if not isinstance(reported, str):
        limitations.append(MISSING_TARGET_REASON)
        return False, 0
    relative = relativize_reported_path(root, reported)
    outside = _lexical_outside(relative)
    if outside and len(relative) > 1024:
        return True, 0
    if not outside and len(relative) > 1024:
        limitations.append(LONG_PATH_REASON)
        return False, 0
    before = len(findings)
    for item in raw:
        finding = _build_finding(item, relative, limitations)
        if finding is not None:
            findings.append(finding)
    produced = len(findings) - before
    if outside and produced == 0:
        return True, 0
    return False, produced


def _build_finding(
    item: object,
    relative: str,
    limitations: list[str],
) -> Finding | None:
    if not isinstance(item, dict):
        limitations.append(INVALID_RESULT_REASON)
        return None
    rule_id = item.get("ID")
    if not isinstance(rule_id, str) or rule_id.strip() == "" or len(rule_id) > 200:
        limitations.append(MISSING_ID_REASON)
        return None
    mapped = _SEVERITY.get(item.get("Severity")) if isinstance(item.get("Severity"), str) else None
    if mapped is None:
        limitations.append(SEVERITY_REASON)
        return None
    severity, confidence = mapped
    title_text = _nonempty(item.get("Title"))
    description = _nonempty(item.get("Description"))
    title = title_text if title_text is not None else rule_id
    explanation = description or title_text or rule_id
    if len(explanation) > 2000:
        explanation = explanation[:2000]
    line = _start_line(item)
    where_path = relative if relative else "."
    try:
        remediation = fallback_remediation(explanation, where_path, line, rule_id)
    except ValueError:
        limitations.append(EMPTY_REMEDIATION_REASON)
        return None
    summary = f"trivy misconfig {rule_id}"
    if len(summary) > 500:
        summary = summary[:500]
    try:
        finding = Finding(
            id=str(uuid.uuid4()),
            fingerprint="ab" * 32,
            title=title,
            severity=severity,
            confidence=confidence,
            kind=FindingKind.MISCONFIGURATION,
            cwe=None,
            cve=None,
            location=Location(path=relative, line=line),
            explanation=explanation,
            evidence=Evidence(
                scanner="trivy",
                scanner_version=__version__,
                rule_pack_version=None,
                summary=summary,
                snippet=None,
                rule_id=rule_id,
            ),
            remediation=remediation,
            references=_references(item.get("PrimaryURL")),
            scanner="trivy",
            scanner_version=__version__,
            false_positive_notes=PATTERN_DISCLAIMER,
            component_id=".",
        )
    except ValueError:
        limitations.append(INVALID_RESULT_REASON)
        return None
    try:
        digest = fingerprint(finding)
    except ValueError:
        return finding
    return finding.model_copy(update={"fingerprint": digest})


def _nonempty(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


def _start_line(item: dict[str, object]) -> int | None:
    cause = item.get("CauseMetadata")
    if not isinstance(cause, dict):
        return None
    start = cause.get("StartLine")
    if isinstance(start, bool) or not isinstance(start, int) or start < 1:
        return None
    return start


def _references(value: object) -> list[str]:
    if not isinstance(value, str) or len(value) > 500 or not value.startswith("https://"):
        return []
    return [value]


def _parse_document(stdout: bytes, *, exit_code: int) -> dict[str, object] | None:
    """Accept one JSON object. Missing or null ``Results`` is empty on exit 0.

    The lowercase key ``results`` is not Trivy's field. Its presence rejects
    the document so those entries are not dropped.
    """

    try:
        parsed = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict) or "results" in parsed:
        return None
    if "Results" not in parsed or parsed["Results"] is None:
        if exit_code != 0:
            return None
        parsed["Results"] = []
        return parsed
    if not isinstance(parsed["Results"], list):
        return None
    return parsed


def _bundle_fallback(stderr: bytes) -> bool:
    text = stderr.decode("utf-8", errors="replace")
    return _FALLBACK_PHRASE in text


def _lexical_outside(path: str) -> bool:
    """Match ``engine._lexical_outside`` so an escaping path reaches the engine."""

    if "\x00" in path or "\\" in path:
        return False
    text = unicodedata.normalize("NFC", path)
    while text.startswith("./"):
        text = text[2:]
    if text.startswith("/") or _drive_path(text):
        return True
    return any(part == ".." for part in text.split("/"))


def _drive_path(path: str) -> bool:
    return len(path) >= 2 and path[0].isalpha() and path[1] == ":"


def _tool_version(binary: str, ctx: ScanContext) -> tuple[bool, str | None]:
    try:
        completed = _spawn([binary, "--version"], ctx, timeout=_PROBE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    if completed.returncode != 0:
        return False, None
    lines = completed.stdout.decode("utf-8", errors="replace").splitlines()
    if not lines or lines[0].strip() == "":
        return True, None
    return True, lines[0].strip()[:200]


def _help_text(binary: str, ctx: ScanContext) -> str:
    try:
        completed = _spawn([binary, "fs", "--help"], ctx, timeout=_PROBE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout.decode("utf-8", errors="replace")


def _spawn(argv: list[str], ctx: ScanContext, *, timeout: int) -> subprocess.CompletedProcess[bytes]:
    """Start one session leader and wait. A timeout kills the group and escapes."""

    process = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ctx.work_dir,
        env=tool_env(ctx),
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


def _tokens(line: str) -> list[str]:
    tokens: list[str] = []
    for part in line.split():
        part = part.removesuffix(",")
        if part:
            tokens.append(part)
    return tokens


def _has_token(help_text: str, name: str) -> bool:
    for line in help_text.splitlines():
        if name in _tokens(line):
            return True
    return False


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _nofollow_token(help_text: str) -> str | None:
    lines = help_text.splitlines()
    index = 0
    while index < len(lines):
        tokens = _tokens(lines[index])
        flag = next((token for token in tokens if token.startswith("-")), None)
        if flag is None:
            index += 1
            continue
        indent = _indent(lines[index])
        block = [lines[index]]
        index += 1
        while index < len(lines) and lines[index].strip() != "" and _indent(lines[index]) > indent:
            block.append(lines[index])
            index += 1
        lowered = "\n".join(block).casefold()
        if "symlink" in lowered and "not follow" in lowered:
            return flag
    return None


def _inspect_tree(root: Path, limits: DetectLimits) -> _Tree:
    """Find disable-dotfiles and an outside symlink without reading file bytes.

    Directory symlinks are not descended. Depth 8 is visited. Its children
    are not. The same directory names OSV skips are skipped here.
    """

    try:
        base = Path(os.path.realpath(root))
    except OSError:
        return _Tree(False, False, False, False)
    config = False
    ignore = False
    secret = False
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
                if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                    if name in _SKIP_DIRECTORY_NAMES or depth >= _MAX_DEPTH:
                        continue
                    pending.append((directory / name, child, depth + 1))
                    continue
                if name == _CONFIG_NAME:
                    config = True
                elif name == _IGNORE_NAME:
                    ignore = True
                elif name == _SECRET_NAME:
                    secret = True
                if stat.S_ISLNK(info.st_mode):
                    if classify_symlink(base, child) == "outside":
                        outside = True
                    files += 1
                    continue
                if stat.S_ISREG(info.st_mode):
                    files += 1
                if files >= limits.max_files:
                    break
        finally:
            iterator.close()
    return _Tree(config, ignore, secret, outside)
