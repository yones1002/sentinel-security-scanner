"""Passive HTTP checks. PR23 supports injected transports only; PR24 owns networking."""

from __future__ import annotations

import hashlib
import importlib.util
import re
import uuid
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from sentinel import __version__
from sentinel.fingerprint import fingerprint
from sentinel.models import (
    Confidence,
    CookieFlag,
    Evidence,
    Finding,
    FindingKind,
    HttpEvidence,
    Location,
    Recommendation,
    Severity,
)
from sentinel.protocols import (
    ComponentScanTarget,
    ProbeResult,
    RequestRecord,
    ScanContext,
    ScannerScope,
    ScannerSkip,
    ScanPluginResult,
)
from sentinel.scanners.admit import classify_request, may_send

if TYPE_CHECKING:
    import httpx

FIXED_PATHS = (
    "/", "/.env", "/.git/HEAD", "/wp-config.php", "/server-status", "/actuator",
    "/actuator/health", "/swagger", "/api/docs", "/admin", "/phpinfo.php",
    "/elmah.axd", "/web.config",
)
MAX_BODY_BYTES = 1_048_576
_SECRET = re.compile(r"password|secret|token|credential", re.IGNORECASE)
_REDACTED = "***"
_SKIP_TRANSPORT = "HTTP transport is not configured; PR23 does not enable network transport"


def _safe_header(value: str) -> str:
    if _SECRET.search(value):
        return _REDACTED
    return value[:200]


def _cookies(headers: httpx.Headers) -> list[CookieFlag]:
    parsed: list[CookieFlag] = []
    for raw in headers.get_list("set-cookie"):
        parts = [part.strip() for part in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        attributes = {part.partition("=")[0].casefold(): part.partition("=")[2] for part in parts[1:]}
        same_site_value = attributes.get("samesite", "").casefold()
        same_site = {"strict": "Strict", "lax": "Lax", "none": "None"}.get(same_site_value)
        parsed.append(CookieFlag(
            name=name[:200], secure="secure" in attributes, http_only="httponly" in attributes,
            samesite=same_site,
        ))
    return parsed


class PassiveHttpScanner:
    name = "passive-http"
    version = __version__
    rule_pack_version = None
    timeout_s = 180
    modes = frozenset({"dynamic"})
    scope = ScannerScope.ROOT

    def __init__(self, transport: httpx.BaseTransport | None = None) -> None:
        self._transport = transport

    def probe(self, ctx: ScanContext) -> ProbeResult:
        if ctx.dynamic_session is None:
            return ProbeResult(False, None, "dynamic session unavailable")
        if importlib.util.find_spec("httpx") is None:
            return ProbeResult(False, None, "install sentinel[dast]")
        return ProbeResult(True, __version__, None)

    def supports(self, component: object) -> bool:
        del component
        return True

    def scan(self, ctx: ScanContext, target: ComponentScanTarget) -> ScanPluginResult:
        del target
        if ctx.dynamic_session is None:
            return ScanPluginResult((), skips=(ScannerSkip(self.name, "dynamic session unavailable", False),))
        if self._transport is None:
            return ScanPluginResult((), skips=(ScannerSkip(self.name, _SKIP_TRANSPORT, False),))
        import httpx

        base = ctx.dynamic_session.base_url.rstrip("/")
        parsed = urlsplit(base)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.query or parsed.fragment:
            return ScanPluginResult((), skips=(ScannerSkip(self.name, "invalid dynamic session base URL", True),))

        findings = []
        records: list[RequestRecord] = []
        skips: list[ScannerSkip] = []
        timeout = httpx.Timeout(30.0, connect=5.0, read=10.0, write=10.0, pool=5.0)
        with httpx.Client(transport=self._transport, timeout=timeout, follow_redirects=False) as client:
            for path in FIXED_PATHS:
                klass = classify_request("GET", path, (), openapi_method=None)
                if not may_send(
                    klass, "GET", confirm_ambiguous_reads=ctx.config.confirm_ambiguous_reads
                ):
                    records.append(RequestRecord(klass.value, "GET", path, False))
                    skips.append(ScannerSkip(self.name, f"withheld {klass.value} GET {path}", False))
                    continue
                records.append(RequestRecord(klass.value, "GET", path, True))
                try:
                    request_headers = {"Origin": "https://sentinel.invalid"} if path == "/" else None
                    with client.stream("GET", base + path, headers=request_headers) as response:
                        raw_body = bytearray()
                        for chunk in response.iter_bytes():
                            raw_body.extend(chunk[: MAX_BODY_BYTES + 1 - len(raw_body)])
                            if len(raw_body) > MAX_BODY_BYTES:
                                break
                        status_code = response.status_code
                        response_headers = response.headers
                except httpx.HTTPError:
                    skips.append(ScannerSkip(self.name, f"request failed for GET {path}", True))
                    continue
                body = bytes(raw_body[:MAX_BODY_BYTES])
                headers = {
                    key.casefold(): _safe_header(value)
                    for key, value in response_headers.items()
                    if key.casefold() in {
                        "strict-transport-security", "content-security-policy", "x-content-type-options",
                        "x-frame-options", "referrer-policy", "content-type", "server",
                        "access-control-allow-origin", "access-control-allow-credentials",
                    }
                }
                cookies = _cookies(response.headers)
                evidence = HttpEvidence(
                    method="GET", url_path=path, status_code=status_code,
                    selected_headers=headers, cookies=cookies,
                    body_sha256=hashlib.sha256(body).hexdigest(), body_length=min(len(raw_body), MAX_BODY_BYTES),
                )
                if status_code == 200 and path in {"/.env", "/.git/HEAD", "/wp-config.php"}:
                    findings.append(_finding(path, status_code, evidence, Severity.HIGH,
                                             "sensitive configuration path returned HTTP 200"))
                elif status_code == 200 and path != "/":
                    findings.append(_finding(path, status_code, evidence, Severity.MEDIUM,
                                             "sensitive or administrative path returned HTTP 200"))
                if path == "/" and status_code == 200:
                    findings.extend(_header_findings(evidence, parsed.scheme))
                    origin = "https://sentinel.invalid"
                    cors = response_headers.get("access-control-allow-origin", "")
                    credentials = response_headers.get("access-control-allow-credentials", "").casefold() == "true"
                    if cors == "*" or cors == origin:
                        severity = Severity.HIGH if credentials else Severity.MEDIUM
                        findings.append(_finding("/", status_code, evidence, severity,
                                                 "CORS permits the Sentinel test origin"))
                for cookie in cookies:
                    session_name = cookie.name.casefold() in {"session", "sid"}
                    insecure_https = parsed.scheme == "https" and not cookie.secure
                    if (session_name and not cookie.http_only) or insecure_https:
                        findings.append(_finding(path, status_code, evidence, Severity.MEDIUM,
                                                 "cookie security flags need review", cookie=cookie))
        return ScanPluginResult(tuple(findings), tuple(skips), requests=tuple(records))


def _finding(
    path: str, status: int, evidence: HttpEvidence, severity: Severity, summary: str,
    *, cookie: CookieFlag | None = None,
) -> Finding:
    rule = "sentinel.passive-http." + ("cookie-flags" if cookie else "http-200")
    finding = Finding(
        id=str(uuid.uuid4()), fingerprint="0" * 64, title=summary, severity=severity,
        confidence=Confidence.MEDIUM if cookie else Confidence.HIGH,
        kind=FindingKind.MISCONFIGURATION, location=Location(endpoint=f"GET {path}"),
        explanation=summary + ". The observed response is evidence, not proof of exploitability.",
        evidence=Evidence(scanner="passive-http", scanner_version=__version__, rule_id=rule,
                          summary=summary, request=evidence),
        remediation=Recommendation(
            what_is_wrong=summary, why_dangerous="It may expose configuration or weaken browser controls.",
            where=path, recommended_fix="Review the response and configure the application or proxy.",
            how_to_verify="Re-run sentinel scan --url <origin> --authorized and confirm the same classified read_candidate check passed.",
        ),
        references=[], scanner="passive-http", scanner_version=__version__,
        false_positive_notes=(
            "Cookie-name heuristics can be wrong."
            if cookie
            else "A reverse proxy may add CSP; this check sees only the response observed by Sentinel."
            if "content-security-policy" in summary
            else "A successful status does not prove the response body contains sensitive data."
        ),
        component_id="url",
    )
    return finding.model_copy(update={"fingerprint": fingerprint(finding)})


def _header_findings(evidence: HttpEvidence, scheme: str) -> list[Finding]:
    headers = evidence.selected_headers
    missing = []
    if scheme == "https" and "strict-transport-security" not in headers:
        missing.append(("strict-transport-security", Severity.MEDIUM))
    if "content-security-policy" not in headers:
        missing.append(("content-security-policy", Severity.INFORMATIONAL))
    if "x-content-type-options" not in headers:
        missing.append(("x-content-type-options", Severity.LOW))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", "").casefold():
        missing.append(("x-frame-options", Severity.MEDIUM))
    if "referrer-policy" not in headers:
        missing.append(("referrer-policy", Severity.LOW))
    return [_finding("/", evidence.status_code, evidence, severity, f"missing {name}") for name, severity in missing]
