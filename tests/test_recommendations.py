"""Catalog contracts for the static surface rows and the fallback template.

The eight surface rule ids keep their current text. Unknown ids, including
ids other adapters emit in fixtures, have no row. Framework sketches are absent.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.recommendations import (
    PATTERN_DISCLAIMER,
    fallback_remediation,
    recommendation_for,
)

_CATALOG = Path(__file__).resolve().parents[1] / "src" / "sentinel" / "recommendations.py"

_SURFACE_ROWS: dict[str, tuple[str, str, str]] = {
    "sentinel.surface.env-file": (
        "A dotenv file is inside the scanned tree.",
        "These files often hold credentials and are easy to commit or to publish into an image.",
        (
            "Keep real environment files out of the tree and out of images. "
            "Commit only a template with placeholder keys."
        ),
    ),
    "sentinel.surface.private-key-filename": (
        "A private-key filename is inside the scanned tree.",
        "A private key file in the tree can be committed or copied into an image.",
        "Remove private keys from the tree and keep them outside the project.",
    ),
    "sentinel.surface.vcs-metadata": (
        "Git metadata is present below the scan root.",
        "Nested Git metadata can publish repository history inside the scanned tree.",
        (
            "Remove nested Git metadata from the tree. The scan root's own .git directory "
            "is not this finding."
        ),
    ),
    "sentinel.surface.wp-config-in-tree": (
        "wp-config.php is inside the scanned tree.",
        "This file often holds database credentials and is easy to publish.",
        "Keep wp-config.php out of published trees and images.",
    ),
    "sentinel.surface.compose-docker-sock": (
        "A compose file contains the literal docker.sock.",
        "The literal docker.sock appears in a compose file.",
        "Remove the docker.sock literal from the compose file.",
    ),
    "sentinel.surface.compose-privileged": (
        "A compose file contains the literal privileged: true.",
        "The literal privileged: true appears in a compose file.",
        "Remove the privileged: true literal from the compose file.",
    ),
    "sentinel.surface.k8s-host-network": (
        "A manifest contains the literal hostNetwork: true.",
        "The literal hostNetwork: true appears under a deployment directory.",
        "Remove the hostNetwork: true literal from the manifest.",
    ),
    "sentinel.surface.world-writable": (
        "A candidate file is world-writable.",
        (
            "A workstation umask is weak evidence. The other-write bit was set on the "
            "candidate itself."
        ),
        "Remove the other-write bit from the candidate file.",
    ),
}

_FRAMEWORKS = (None, "", "laravel", "go", "express", "wordpress")

# Ids already emitted by adapter fixtures. None of them is a catalog key.
_UNMAPPED = (
    "",
    "sentinel.fixture.marker",
    "sentinel.semgrep.example",
    "B608",
    "DS-0002",
    "GHSA-zzzz-yyyy-xxxx",
    "GO-2024-0001",
)

_BANNED = ("shell=True", "os.system", "pickle.loads")

_ABSENT_SKETCHES = (
    "$users = DB::select('select id from users where email = ?', [$email]);",
    'row := db.QueryRowContext(ctx, "SELECT id FROM users WHERE email = $1", email)',
    'res.setHeader("X-Content-Type-Options", "nosniff");',
)


def test_eight_surface_rows_keep_their_text() -> None:
    assert len(_SURFACE_ROWS) == 8
    for rule_id, (what_is_wrong, why_dangerous, recommended_fix) in _SURFACE_ROWS.items():
        row = recommendation_for(rule_id, None)
        assert row is not None
        assert row.what_is_wrong == what_is_wrong
        assert row.why_dangerous == why_dangerous
        assert row.recommended_fix == recommended_fix
        assert row.where == "path"
        assert row.secure_sketch is None
        assert row.sketch_language is None
        assert row.how_to_verify == (
            "Re-run sentinel scan on this path and confirm rule "
            f"{rule_id} is absent for path."
        )


@pytest.mark.parametrize("framework", _FRAMEWORKS)
def test_framework_does_not_change_a_surface_row(framework: str | None) -> None:
    for rule_id in _SURFACE_ROWS:
        base = recommendation_for(rule_id, None)
        found = recommendation_for(rule_id, framework)
        assert found == base
        assert found is not None
        assert found.secure_sketch is None
        assert found.sketch_language is None


@pytest.mark.parametrize("rule_id", _UNMAPPED)
@pytest.mark.parametrize("framework", _FRAMEWORKS)
def test_unmapped_rule_ids_return_none(rule_id: str, framework: str | None) -> None:
    assert recommendation_for(rule_id, framework) is None


def test_catalog_source_has_no_banned_text_or_framework_sketches() -> None:
    text = _CATALOG.read_text(encoding="utf-8")
    for banned in _BANNED:
        assert banned not in text
    for sketch in _ABSENT_SKETCHES:
        assert sketch not in text


def test_fallback_redacts_and_uses_one_sentence() -> None:
    fix = fallback_remediation(
        "password=hunter2 was matched",
        "apps/api/.env",
        None,
        "sentinel.surface.env-file",
    )
    assert fix.what_is_wrong == "password=*** was matched"
    assert fix.recommended_fix == fix.what_is_wrong
    assert fix.why_dangerous == PATTERN_DISCLAIMER
    assert fix.where == "apps/api/.env"
    assert fix.secure_sketch is None
    assert fix.sketch_language is None
    assert fix.how_to_verify == (
        "Re-run sentinel scan on this path and confirm rule "
        "sentinel.surface.env-file is absent for apps/api/.env."
    )


def test_fallback_caps_text_at_200_and_keeps_the_line() -> None:
    fix = fallback_remediation("m" * 240, "apps/api/app.py", 12, "sentinel.fixture.marker")
    assert fix.what_is_wrong == "m" * 200
    assert fix.recommended_fix == "m" * 200
    assert len(fix.what_is_wrong) == 200
    assert fix.why_dangerous == PATTERN_DISCLAIMER
    assert fix.where == "apps/api/app.py:12"
    assert fix.secure_sketch is None
    assert fix.sketch_language is None
    assert fix.how_to_verify == (
        "Re-run sentinel scan on this path and confirm rule "
        "sentinel.fixture.marker is absent for apps/api/app.py:12."
    )


def test_fallback_rejects_an_empty_message() -> None:
    with pytest.raises(ValueError, match="remediation message is empty"):
        fallback_remediation("", "apps/api/.env", 1, "sentinel.surface.env-file")
