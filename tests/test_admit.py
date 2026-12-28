from __future__ import annotations

import httpx
import pytest

from sentinel.scanners.admit import RequestClass, classify_request, may_send


@pytest.mark.parametrize(
    ("method", "path", "keys", "expected"),
    [
        ("GET", "/health", (), RequestClass.READ_CANDIDATE),
        ("HEAD", "/", (), RequestClass.READ_CANDIDATE),
        ("POST", "/health", (), RequestClass.STATE_CHANGING),
        ("GET", "/logout", (), RequestClass.STATE_CHANGING),
        ("GET", "/user_logout", (), RequestClass.STATE_CHANGING),
        ("GET", "/user%2Flogout", (), RequestClass.STATE_CHANGING),
        ("GET", "/sign-off", (), RequestClass.STATE_CHANGING),
        ("GET", "/health", ("delete",), RequestClass.STATE_CHANGING),
        ("GET", "/health", ("next_step",), RequestClass.READ_CANDIDATE),
        ("BREW", "/health", (), RequestClass.AMBIGUOUS),
        ("GET", "", (), RequestClass.AMBIGUOUS),
        ("GET", "health", (), RequestClass.AMBIGUOUS),
    ],
)
def test_classify_request(method, path, keys, expected) -> None:
    assert classify_request(method, path, keys, openapi_method=None) is expected


def test_query_values_are_never_part_of_admission() -> None:
    assert classify_request("GET", "/health", (), openapi_method=None) is RequestClass.READ_CANDIDATE


def test_openapi_non_read_method_is_state_changing() -> None:
    assert classify_request("GET", "/health", (), openapi_method="POST") is RequestClass.STATE_CHANGING


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_confirm_ambiguous_never_releases_mutations(method: str) -> None:
    assert not may_send(RequestClass.STATE_CHANGING, method, confirm_ambiguous_reads=True)


def test_only_candidates_send_by_default_and_confirmation_is_narrow() -> None:
    assert may_send(RequestClass.READ_CANDIDATE, "GET")
    assert may_send(RequestClass.READ_CANDIDATE, "HEAD")
    assert not may_send(RequestClass.AMBIGUOUS, "GET")
    assert may_send(RequestClass.AMBIGUOUS, "GET", confirm_ambiguous_reads=True)
    assert not may_send(RequestClass.AMBIGUOUS, "POST", confirm_ambiguous_reads=True)


def test_mock_transport_never_receives_post_even_when_ambiguous_reads_confirmed() -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        for method, klass in (("GET", RequestClass.READ_CANDIDATE),
                              ("GET", RequestClass.AMBIGUOUS),
                              ("POST", RequestClass.STATE_CHANGING)):
            if may_send(klass, method, confirm_ambiguous_reads=True):
                client.request(method, "https://sentinel.invalid/fixture")

    assert methods == ["GET", "GET"]
