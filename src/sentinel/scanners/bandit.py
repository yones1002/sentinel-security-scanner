"""Bandit adapter. One process per Python component, only when Semgrep did not run.

The binary is ``shutil.which("bandit")``. CI does not need Bandit installed.
``--ini`` and ``--exit-zero`` come from that binary's ``--help``. A project
``.bandit`` file is not opened. ``engine.py`` records a scan timeout; this
module does not.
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
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from sentinel import __version__
from sentinel.config import DetectLimits
from sentinel.engine import BANDIT_DISABLED_REASON, OUTSIDE_TARGET_REASON, remember_group
from sentinel.errors import ScannerError
from sentinel.fingerprint import fingerprint
from sentinel.fs import classify_symlink, open_inside
from sentinel.models import (
    Component,
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    Language,
    Location,
    Severity,
)
from sentinel.protocols import (
    ComponentScanTarget,
    ProbeResult,
    ScanContext,
    ScannerScope,
    ScannerSkip,
    ScanPluginResult,
)
from sentinel.recommendations import PATTERN_DISCLAIMER, fallback_remediation
from sentinel.redact import redact_snippet
from sentinel.scanners.semgrep import SemgrepScanner, relativize_reported_path, tool_env

NOT_FOUND_REASON = "bandit not found on PATH"
VERSION_FAILED_REASON = "bandit version check failed"
CONFIG_REASON = "bandit project config present and this binary has no --ini override"
NOFOLLOW_REASON = (
    "tree contains a symlink that resolves outside the target "
    "and this bandit build has no no-follow flag"
)
NON_JSON_REASON = "bandit returned non-JSON output"
MISSING_ID_REASON = "bandit result has no test id"
SEVERITY_REASON = "bandit result severity is not recognized"
CONFIDENCE_REASON = "bandit result confidence is not recognized"
EMPTY_REMEDIATION_REASON = "bandit result dropped, empty remediation"
INVALID_RESULT_REASON = "bandit result dropped, invalid result"
MISSING_PATH_REASON = "bandit result has no filename"
EMPTY_PATH_REASON = "bandit result dropped, refused empty path"
NUL_PATH_REASON = "bandit result dropped, refused NUL in path"
BACKSLASH_PATH_REASON = "bandit result dropped, refused backslash in path"
LONG_PATH_REASON = "bandit result path exceeds 1024 characters"
_OUTSIDE_SYMLINK = "skipped symlink outside target"
_READ_SKIPPED = "read skipped"
_INI_NAME = "sentinel-bandit.ini"
_INI_TEXT = (
    "# sentinel-owned empty bandit config\n# no output, no exclude, no tests\n"
)
_PROBE_TIMEOUT_S = 30
_MAX_DEPTH = 8
_SEVERITY = {
    "LOW": Severity.LOW,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
}
_CONFIDENCE = {
    "LOW": Confidence.LOW,
    "MEDIUM": Confidence.MEDIUM,
    "HIGH": Confidence.HIGH,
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
class _Plan:
    """What probe decided. ``scan`` launches only when ``available`` is true."""

    available: bool
    failed: bool
    reason: str | None
    tool_version: str | None = None
    binary: str | None = None
    use_ini: bool = False
    exit_zero: bool = False
    nofollow: str | None = None


class BanditScanner:
    """Bandit once per Python component. Skipped when this scan's Semgrep probe ran."""

    name = "bandit"
    version = __version__
    rule_pack_version: str | None = None
    timeout_s = 300
    modes = frozenset({"static"})
    scope = ScannerScope.COMPONENT

    def probe(self, ctx: ScanContext) -> ProbeResult:
        plan = self._plan(ctx)
        return ProbeResult(plan.available, plan.tool_version, plan.reason, failed=plan.failed)

    def supports(self, component: Component) -> bool:
        return Language.PYTHON in component.languages

    def scan(self, ctx: ScanContext, target: ComponentScanTarget) -> ScanPluginResult:
        plan = self._plan(ctx)
        if not plan.available or plan.binary is None or ctx.target is None:
            reason = plan.reason or NOT_FOUND_REASON
            return ScanPluginResult(
                findings=(),
                skips=(ScannerSkip(self.name, reason, plan.failed),),
            )
        try:
            output = _output_path(ctx.work_dir, target.component.component_id)
            ini_path = _write_ini(ctx.work_dir) if plan.use_ini else None
        except OSError as exc:
            raise ScannerError("bandit could not be started") from exc
        argv = _argv(plan, target, ini_path=ini_path, output=output)
        try:
            _spawn(argv, ctx, timeout=self.timeout_s)
        except OSError as exc:
            raise ScannerError("bandit could not be started") from exc
        parsed = _parse_output(output)
        if parsed is None:
            return ScanPluginResult(
                findings=(),
                skips=(ScannerSkip(self.name, NON_JSON_REASON, True),),
            )
        findings, limitations, force_fail = _collect(parsed, Path(ctx.target))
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
    """Disable Bandit only when this scan's Semgrep probe is available."""

    if SemgrepScanner().probe(ctx).available:
        return _Plan(False, False, BANDIT_DISABLED_REASON)
    binary = shutil.which("bandit")
    if binary is None:
        return _Plan(False, False, NOT_FOUND_REASON)
    started, version = _tool_version(binary, ctx)
    if not started:
        return _Plan(False, True, VERSION_FAILED_REASON)
    if ctx.target is None:
        return _Plan(True, False, None, tool_version=version, binary=binary)
    entries = _option_entries(_help_text(binary, ctx))
    present, outside = _inspect_tree(Path(ctx.target), ctx.config.detect)
    use_ini = _has_flag(entries, "--ini")
    if not use_ini and present:
        return _Plan(False, False, CONFIG_REASON, tool_version=version)
    nofollow = _nofollow_token(entries)
    if outside and nofollow is None:
        return _Plan(False, False, NOFOLLOW_REASON, tool_version=version)
    return _Plan(
        True,
        False,
        None,
        tool_version=version,
        binary=binary,
        use_ini=use_ini,
        exit_zero=_has_flag(entries, "--exit-zero"),
        nofollow=nofollow if outside else None,
    )


def _argv(
    plan: _Plan,
    target: ComponentScanTarget,
    *,
    ini_path: Path | None,
    output: Path,
) -> list[str]:
    if plan.binary is None:
        raise ScannerError("bandit could not be started")
    argv = [plan.binary, "-r", str(target.component.root)]
    if target.exclude_roots:
        argv.extend(["-x", ",".join(str(path) for path in target.exclude_roots)])
    argv.extend(["-f", "json", "-q"])
    if plan.exit_zero:
        argv.append("--exit-zero")
    if ini_path is not None:
        argv.extend(["--ini", str(ini_path)])
    if plan.nofollow is not None:
        argv.append(plan.nofollow)
    argv.extend(["-o", str(output)])
    return argv


def _output_path(work_dir: Path, component_id: str) -> Path:
    """One file directly under ``work_dir``. ``/`` in a component id cannot escape."""

    label = "root" if component_id == "." else component_id.replace("/", "__")
    if (
        label in {"", ".", ".."}
        or "/" in label
        or "\\" in label
        or "\x00" in label
        or ".." in label
    ):
        raise ScannerError("bandit output path escaped the work directory")
    path = work_dir / f"bandit-{label}.json"
    if path.parent.resolve() != Path(work_dir).resolve():
        raise ScannerError("bandit output path escaped the work directory")
    return path


def _write_ini(work_dir: Path) -> Path:
    path = work_dir / _INI_NAME
    path.write_text(_INI_TEXT, encoding="utf-8")
    return path


def _collect(
    results: list[object],
    root: Path,
) -> tuple[list[Finding], list[str], bool]:
    findings: list[Finding] = []
    limitations: list[str] = []
    outside_count = 0
    for item in results:
        if not isinstance(item, dict):
            limitations.append(INVALID_RESULT_REASON)
            continue
        disposition, relative = _classify_filename(item.get("filename"), root)
        if disposition == "drop":
            limitations.append(relative)
            continue
        if disposition == "long-outside":
            outside_count += 1
            continue
        if disposition == "long-inside":
            limitations.append(LONG_PATH_REASON)
            continue
        if disposition == "outside":
            outside_count += 1
            _finding, limitation = _build_finding(item, relative)
            if limitation is not None:
                limitations.append(limitation)
            continue
        finding, limitation = _build_finding(item, relative)
        if limitation is not None:
            limitations.append(limitation)
        if finding is not None:
            findings.append(finding)
    if outside_count:
        limitations.append(f"dropped {outside_count} tool paths outside target")
        return [], limitations, True
    return findings, limitations, False


def _classify_filename(reported: object, root: Path) -> tuple[str, str]:
    """Return ``(disposition, path-or-limitation)``.

    Any outside path fails the invocation, including one that could be a
    valid Finding. A path longer than ``Location.path`` is not emitted. An
    inside path of that length drops only that result.
    """

    if not isinstance(reported, str):
        return "drop", MISSING_PATH_REASON
    if reported == "":
        return "drop", EMPTY_PATH_REASON
    if "\x00" in reported:
        return "drop", NUL_PATH_REASON
    if "\\" in reported:
        return "drop", BACKSLASH_PATH_REASON
    relative = relativize_reported_path(root, reported)
    outside = _lexical_outside(relative)
    if outside and len(relative) > 1024:
        return "long-outside", relative
    if not outside and len(relative) > 1024:
        return "long-inside", relative
    if not outside:
        opened = open_inside(root, relative, max_bytes=0)
        limitation = opened.limitation
        if limitation is not None and limitation.startswith(_OUTSIDE_SYMLINK):
            outside = True
        elif limitation is not None and not limitation.startswith(_READ_SKIPPED):
            return "drop", limitation
    if outside:
        return "outside", relative
    return "inside", relative


def _build_finding(
    result: Mapping[str, object],
    relative: str,
) -> tuple[Finding | None, str | None]:
    test_id = result.get("test_id")
    if not isinstance(test_id, str) or test_id.strip() == "" or len(test_id) > 200:
        return None, MISSING_ID_REASON
    severity_name = result.get("issue_severity")
    if not isinstance(severity_name, str) or severity_name not in _SEVERITY:
        return None, SEVERITY_REASON
    confidence_name = result.get("issue_confidence")
    if isinstance(confidence_name, str) and confidence_name in _CONFIDENCE:
        confidence = _CONFIDENCE[confidence_name]
        confidence_note = None
    else:
        confidence = Confidence.LOW
        confidence_note = CONFIDENCE_REASON
    message = result.get("issue_text")
    if not isinstance(message, str) or message.strip() == "":
        return None, EMPTY_REMEDIATION_REASON
    line = _line_number(result.get("line_number"))
    try:
        remediation = fallback_remediation(message, relative, line, test_id)
    except ValueError:
        return None, EMPTY_REMEDIATION_REASON
    explanation = message if len(message) <= 2000 else message[:2000]
    summary = f"bandit matched {test_id}"
    if len(summary) > 500:
        summary = summary[:500]
    try:
        finding = Finding(
            id=str(uuid.uuid4()),
            fingerprint="ab" * 32,
            title=test_id,
            severity=_SEVERITY[severity_name],
            confidence=confidence,
            kind=FindingKind.POTENTIAL,
            cwe=_cwe(result.get("issue_cwe")),
            cve=None,
            location=Location(path=relative, line=line),
            explanation=explanation,
            evidence=Evidence(
                scanner="bandit",
                scanner_version=__version__,
                rule_pack_version=None,
                summary=summary,
                snippet=_snippet(result.get("code")),
                rule_id=test_id,
            ),
            remediation=remediation,
            references=_references(result.get("more_info")),
            scanner="bandit",
            scanner_version=__version__,
            fingerprint_version="v1",
            false_positive_notes=PATTERN_DISCLAIMER,
            component_id=".",
        )
    except ValueError:
        return None, INVALID_RESULT_REASON
    note = confidence_note
    try:
        digest = fingerprint(finding)
    except ValueError:
        return finding, note
    return finding.model_copy(update={"fingerprint": digest}), note


def _line_number(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _cwe(value: object) -> str | None:
    if not isinstance(value, dict):
        return None
    identifier = value.get("id")
    if isinstance(identifier, bool) or not isinstance(identifier, int) or identifier < 0:
        return None
    return f"CWE-{identifier}"


def _references(value: object) -> list[str]:
    if not isinstance(value, str) or len(value) > 500 or not value.startswith("https://"):
        return []
    return [value]


def _snippet(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = redact_snippet(value)
    if text is None or text == "":
        return None
    return text


def _parse_output(path: Path) -> list[object] | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    results = parsed.get("results")
    if not isinstance(results, list):
        return None
    return results


def _lexical_outside(path: str) -> bool:
    """Match the engine rule. NUL and backslash are not escaping paths."""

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
        completed = _spawn([binary, "--help"], ctx, timeout=_PROBE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout.decode("utf-8", errors="replace")


def _spawn(
    argv: list[str],
    ctx: ScanContext,
    *,
    timeout: int,
) -> subprocess.CompletedProcess[bytes]:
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
    if pgid is not None and (
        pgid <= 1 or pgid != pid or pgid == os.getpid() or pgid == os.getpgrp()
    ):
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
    return parts[0].removesuffix(",")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _has_flag(entries: list[tuple[str, str]], name: str) -> bool:
    return any(token == name for token, _text in entries)


def _nofollow_token(entries: list[tuple[str, str]]) -> str | None:
    for token, text in entries:
        lowered = text.casefold()
        if "symlink" in lowered and "not follow" in lowered:
            return token
    return None


def _inspect_tree(root: Path, limits: DetectLimits) -> tuple[bool, bool]:
    """Return whether ``.bandit`` exists and whether a symlink leaves the root.

    Directory symlinks are not descended. A symlink named ``.bandit`` counts
    and is not opened. Depth 8 is visited. Its children are not. The file cap
    stops the walk. Skip-directory names match detection.
    """

    try:
        base = Path(os.path.realpath(root))
    except OSError:
        return False, False
    present = False
    outside = False
    files = 0
    entered = 0
    pending: deque[tuple[Path, str, int]] = deque([(base, "", 0)])
    while pending and files < limits.max_files and entered < limits.max_directories:
        directory, rel, depth = pending.popleft()
        entered += 1
        saved, dotnet = _list_dir(directory)
        for name, info in saved:
            child = name if rel == "" else f"{rel}/{unicodedata.normalize('NFC', name)}"
            kind = _note_entry(
                base,
                name,
                info,
                child,
                dotnet=dotnet,
                depth=depth,
            )
            if kind == "bandit":
                present = True
                if stat.S_ISLNK(info.st_mode) and classify_symlink(base, child) == "outside":
                    outside = True
                elif stat.S_ISREG(info.st_mode):
                    files += 1
                continue
            if kind == "link":
                if classify_symlink(base, child) == "outside":
                    outside = True
                files += 1
                continue
            if kind == "dir":
                pending.append((directory / name, child, depth + 1))
                continue
            if kind == "file":
                files += 1
            if files >= limits.max_files:
                break
    return present, outside


def _list_dir(directory: Path) -> tuple[list[tuple[str, os.stat_result]], bool]:
    saved: list[tuple[str, os.stat_result]] = []
    dotnet = False
    try:
        iterator = os.scandir(directory)
    except OSError:
        return saved, False
    try:
        for entry in iterator:
            name = entry.name
            if name in {"", ".", ".."}:
                continue
            try:
                info = os.lstat(entry.path)
            except OSError:
                continue
            if name.endswith((".csproj", ".sln")) and (
                stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            ):
                dotnet = True
            saved.append((name, info))
    finally:
        iterator.close()
    return saved, dotnet


def _note_entry(
    base: Path,
    name: str,
    info: os.stat_result,
    child: str,
    *,
    dotnet: bool,
    depth: int,
) -> str:
    del base, child
    if name == ".bandit":
        return "bandit"
    if stat.S_ISLNK(info.st_mode):
        return "link"
    if stat.S_ISDIR(info.st_mode):
        skipped = name in _SKIP_DIRECTORY_NAMES or (name in {"bin", "obj"} and dotnet)
        if skipped or depth >= _MAX_DEPTH:
            return "skip"
        return "dir"
    if stat.S_ISREG(info.st_mode):
        return "file"
    return "skip"
