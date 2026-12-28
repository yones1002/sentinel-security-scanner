"""Fail-closed request admission for passive HTTP checks."""

from __future__ import annotations

from enum import StrEnum
from urllib.parse import unquote


class RequestClass(StrEnum):
    READ_CANDIDATE = "read_candidate"
    AMBIGUOUS = "ambiguous"
    STATE_CHANGING = "state_changing"


MUTATION_TOKENS = frozenset(
    {
        "logout", "logoff", "log-out", "signout", "sign-off", "delete", "remove",
        "destroy", "drop", "reset", "revoke", "unsubscribe", "webhook", "callback",
        "purge", "cancel", "disable", "enable", "wipe", "transfer", "pay", "checkout",
    }
)
_SPLIT_CHARS = "-_/ .=".replace(" ", "")
_MUTATION_ATOMS = frozenset(token for token in MUTATION_TOKENS if not any(c in token for c in _SPLIT_CHARS))


def _has_mutation_token(value: str) -> bool:
    decoded = unquote(value).casefold()
    if decoded in MUTATION_TOKENS:
        return True
    pieces = decoded
    for separator in _SPLIT_CHARS:
        pieces = pieces.replace(separator, " ")
    return any(piece in _MUTATION_ATOMS for piece in pieces.split())


def classify_request(
    method: str,
    path: str,
    query_keys: tuple[str, ...],
    *,
    openapi_method: str | None,
) -> RequestClass:
    """Classify from already-known request metadata; never performs I/O."""
    try:
        if (
            not isinstance(method, str)
            or not method
            or not isinstance(path, str)
            or not path.startswith("/")
            or any(char in path for char in "\\?#\x00")
        ):
            return RequestClass.AMBIGUOUS
        normalized = method.upper()
        if openapi_method is not None and openapi_method.upper() not in {"GET", "HEAD"}:
            return RequestClass.STATE_CHANGING
        segments = (part for part in path.split("/") if part)
        if any(_has_mutation_token(part) for part in segments):
            return RequestClass.STATE_CHANGING
        if any(not isinstance(key, str) or _has_mutation_token(key) for key in query_keys):
            return RequestClass.STATE_CHANGING
        if normalized in {"GET", "HEAD"}:
            return RequestClass.READ_CANDIDATE
        if normalized in {"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"}:
            return RequestClass.STATE_CHANGING
    except Exception:  # noqa: BLE001 - classifier failures must fail closed as ambiguous.
        return RequestClass.AMBIGUOUS
    return RequestClass.AMBIGUOUS


def may_send(
    request_class: RequestClass, method: str, *, confirm_ambiguous_reads: bool = False
) -> bool:
    """Apply the send gate without changing the admission classification."""
    normalized = method.upper() if isinstance(method, str) else ""
    if request_class is RequestClass.READ_CANDIDATE:
        return normalized in {"GET", "HEAD"}
    return (
        request_class is RequestClass.AMBIGUOUS
        and confirm_ambiguous_reads
        and normalized in {"GET", "HEAD"}
    )
