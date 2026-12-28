from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx

from sentinel.config import Authorization, DetectLimits, ScanConfig
from sentinel.models import Component, ComponentKind
from sentinel.protocols import ComponentScanTarget, DynamicSession, ScanContext, ScanMode
from sentinel.scanners.passive_http import FIXED_PATHS, PassiveHttpScanner

TARGET = ComponentScanTarget(Component("url", Path("."), (), (), (), ComponentKind.APPLICATION), ())


def _context(tmp_path: Path, *, session: bool = True, confirm: bool = False) -> ScanContext:
    return ScanContext(
        scan_id="00000000-0000-4000-8000-000000000001", mode=ScanMode.DYNAMIC,
        target=None, url="https://example.test", url_host="example.test", pinned_address="192.0.2.1",
        started_at=datetime.now(UTC), components=(),
        config=ScanConfig(DetectLimits(), False, "critical", False, None, (), (), confirm),
        authorization=Authorization(True), work_dir=tmp_path,
        dynamic_session=DynamicSession("https://example.test", (), None) if session else None,
    )


def test_probe_requires_dynamic_session(tmp_path: Path) -> None:
    assert not PassiveHttpScanner().probe(_context(tmp_path, session=False)).available


def test_without_transport_never_opens_a_socket(tmp_path: Path) -> None:
    result = PassiveHttpScanner().scan(_context(tmp_path), TARGET)
    assert result.findings == ()
    assert result.requests == ()
    assert "PR23 does not enable network transport" in result.skips[0].reason


def test_mock_transport_sends_only_fixed_admitted_gets(tmp_path: Path) -> None:
    sent: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.url.path))
        return httpx.Response(404, headers={"Content-Type": "text/plain"}, content=b"not found")

    scanner = PassiveHttpScanner(httpx.MockTransport(handler))
    result = scanner.scan(_context(tmp_path), TARGET)

    assert sent == [("GET", path) for path in FIXED_PATHS]
    assert all(item.sent and item.request_class == "read_candidate" for item in result.requests)
    assert result.findings == ()
    assert not result.skips


def test_mock_timeout_is_a_failed_skip_and_never_leaks_exception_text(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Bearer SUPERSECRET")

    result = PassiveHttpScanner(httpx.MockTransport(handler)).scan(_context(tmp_path), TARGET)

    assert len(result.skips) == len(FIXED_PATHS)
    assert all(skip.failed for skip in result.skips)
    assert "SUPERSECRET" not in str(result)
    assert "Bearer" not in str(result)


def test_evidence_redacts_headers_and_never_stores_cookie_or_authorization_values(
    tmp_path: Path,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200 if request.url.path == "/" else 404,
            headers=[
                ("Content-Type", "text/html"),
                ("Set-Cookie", "session=SUPERSECRET; HttpOnly"),
                ("Authorization", "Bearer SUPERSECRET"),
                ("Server", "secret-backend"),
            ],
            content=b"fixture response body",
        )

    result = PassiveHttpScanner(httpx.MockTransport(handler)).scan(_context(tmp_path), TARGET)
    rendered = " ".join(finding.model_dump_json() for finding in result.findings)

    assert result.findings
    assert "SUPERSECRET" not in rendered
    assert "Bearer" not in rendered
    assert "set-cookie" not in rendered.casefold()
    assert "authorization" not in rendered.casefold()
    assert "server-backend" not in rendered
    assert '"server":"***"' in rendered
    assert all(finding.evidence.request.body_stored is False for finding in result.findings)
    assert all(finding.evidence.request.body_sha256 for finding in result.findings)
    assert all(finding.evidence.request.body_length == len(b"fixture response body") for finding in result.findings)


def test_root_request_has_single_fixed_cors_origin(tmp_path: Path) -> None:
    origins: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            origins.append(request.headers.get("origin"))
        return httpx.Response(404)

    PassiveHttpScanner(httpx.MockTransport(handler)).scan(_context(tmp_path), TARGET)
    assert origins == ["https://sentinel.invalid"]


def test_session_cookie_flags_only_record_name_and_attributes(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200 if request.url.path == "/" else 404,
                              headers=[("Set-Cookie", "sid=SUPERSECRET; Path=/")])

    result = PassiveHttpScanner(httpx.MockTransport(handler)).scan(_context(tmp_path), TARGET)
    cookies = [cookie for finding in result.findings for cookie in finding.evidence.request.cookies]
    assert cookies
    assert cookies[0].name == "sid"
    assert not cookies[0].http_only
    assert "SUPERSECRET" not in " ".join(f.model_dump_json() for f in result.findings)
