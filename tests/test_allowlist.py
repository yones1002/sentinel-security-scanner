"""Start allowlist. No Docker import and no execution of the target."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from sentinel.detect import detect
from sentinel.models import Component, ComponentKind, Framework, Language
from sentinel.sandbox.allowlist import plan_start
from sentinel.sandbox.spec import StartPlan

_FASTAPI = (
    "python",
    "-m",
    "uvicorn",
    "{module}:application",
    "--host",
    "0.0.0.0",
    "--port",
    "8080",
)
_FLASK = (
    "python",
    "-m",
    "flask",
    "--app",
    "{module}:application",
    "run",
    "--host",
    "0.0.0.0",
    "--port",
    "8080",
)


def _component(
    root: Path,
    *,
    frameworks: tuple[Framework, ...] = (),
    languages: tuple[Language, ...] = (),
) -> Component:
    return Component(
        component_id="app",
        root=root,
        languages=languages,
        frameworks=frameworks,
        evidence=(),
        kind=ComponentKind.APPLICATION,
    )


def _write(root: Path, relative: str, source: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def _expect(module: str, framework: str) -> StartPlan:
    template = _FASTAPI if framework == "FastAPI" else _FLASK
    argv = tuple(item.format(module=module) for item in template)
    return StartPlan(argv=argv, image_key="python", tmpfs_exec=False)


def test_fastapi_app_py_uses_app_application(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(
        root,
        "app.py",
        "value = 'before'\napp = 1\napplication = FastAPI()\nafter = False\n",
    )
    plan = plan_start(_component(root, frameworks=(Framework.LARAVEL,)))
    assert plan == _expect("app", "FastAPI")


def test_fastapi_main_py_uses_main_application(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "main.py", "application = FastAPI()\n")
    assert plan_start(_component(root)) == _expect("main", "FastAPI")


def test_fastapi_app_main_py_uses_app_main_application(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "app/main.py", "ready = 1\napplication = FastAPI()\ndone = 2\n")
    assert plan_start(_component(root)) == _expect("app.main", "FastAPI")


def test_flask_app_py_uses_the_flask_cli(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(
        root,
        "app.py",
        "app = FastAPI()\nready = True\napplication = Flask()\ndone = 'ok'\n",
    )
    plan = plan_start(_component(root))
    assert plan == _expect("app", "Flask")
    assert plan is not None
    assert "uvicorn" not in plan.argv


def test_annassign_and_nested_assign_do_not_count(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(
        root,
        "app.py",
        "def make():\n"
        "    application = Flask()\n"
        "application: object = Flask()\n"
        "application = FastAPI()\n"
        "other = 1\n",
    )
    assert plan_start(_component(root)) == _expect("app", "FastAPI")


def test_source_is_parsed_not_executed(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(
        root,
        "app.py",
        "raise SystemExit('executed')\napplication = FastAPI()\n",
    )
    assert plan_start(_component(root)) == _expect("app", "FastAPI")


def test_in_root_symlink_can_qualify(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "real_app.py", "application = FastAPI()\n")
    (root / "app.py").symlink_to((root / "real_app.py").resolve())
    assert plan_start(_component(root)) == _expect("app", "FastAPI")


def test_rejected_application_does_not_fall_through(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "main.py", "application = FastAPI()\n")
    _write(root, "app/main.py", "application = FastAPI()\n")
    samples = (
        "application = create_app()\n",
        "application = fastapi.FastAPI()\n",
        "app = FastAPI()\n",
        "application = app = FastAPI()\n",
        "application = FastAPI()\napplication = Flask()\n",
        "application = FastAPI()\napplication = create_app()\n",
        "application = (\n",
        "def make():\n    application = FastAPI()\n",
    )
    for source in samples:
        _write(root, "app.py", source)
        assert plan_start(_component(root)) is None


def test_directory_named_app_py_does_not_fall_through(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").mkdir()
    _write(root, "main.py", "application = FastAPI()\n")
    assert plan_start(_component(root)) is None


def test_outside_symlink_does_not_fall_through(tmp_path: Path) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("application = FastAPI()\n", encoding="utf-8")
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").symlink_to(outside)
    _write(root, "main.py", "application = FastAPI()\n")
    assert plan_start(_component(root)) is None


def test_over_cap_source_does_not_fall_through(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    payload = b"application = FastAPI()\n" + b"x" * 1_048_576
    assert len(payload) > 1_048_576
    (root / "app.py").write_bytes(payload)
    _write(root, "main.py", "application = FastAPI()\n")
    assert plan_start(_component(root)) is None


def test_laravel_label_without_a_python_file_has_no_plan(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "composer.json", '{"require": {"laravel/framework": "11.0.0"}}\n')
    _write(root, "artisan", "#!/usr/bin/env php\n")
    plan = plan_start(_component(root, frameworks=(Framework.LARAVEL,)))
    assert plan is None


def test_server_js_has_priority_over_index_js(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "server.js", "console.log('no')\n")
    _write(root, "index.js", "console.log('no')\n")
    plan = plan_start(_component(root, frameworks=(Framework.EXPRESS,)))
    assert plan == StartPlan(argv=("node", "server.js"), image_key="node", tmpfs_exec=False)


def test_node_falls_back_to_regular_index_js(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "index.js", "console.log('ready')\n")
    assert plan_start(_component(root)) == StartPlan(
        argv=("node", "index.js"), image_key="node", tmpfs_exec=False
    )


def test_python_candidate_keeps_priority_and_fail_closed_behavior(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "app.py", "application = FastAPI()\n")
    _write(root, "server.js", "console.log('ready')\n")
    assert plan_start(_component(root)) == _expect("app", "FastAPI")
    _write(root, "app.py", "application = create_app()\n")
    assert plan_start(_component(root)) is None


def test_laravel_needs_real_evidence_and_vendor(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "composer.json", '{"require": {"laravel/framework": "^10"}}\n')
    _write(root, "artisan", "#!/usr/bin/env php\n")
    (root / "vendor").mkdir()
    component = detect(root).components[0]
    assert Framework.LARAVEL in component.frameworks
    assert plan_start(component) == StartPlan(
        argv=("php", "artisan", "serve", "--host=0.0.0.0", "--port=8080"),
        image_key="php",
        tmpfs_exec=False,
    )
    (root / "vendor").rmdir()
    assert plan_start(component) is None


@pytest.mark.parametrize("manifest", ["not-json", "[]", "{}", '{"require": {"other": "1"}}'])
def test_laravel_rejects_malformed_or_unrelated_manifest(tmp_path: Path, manifest: str) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "composer.json", manifest)
    _write(root, "artisan", "<?php\n")
    (root / "vendor").mkdir()
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None


def test_laravel_requires_artisan_and_real_vendor_directory(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "composer.json", '{"require-dev": {"laravel/framework": "^10"}}')
    (root / "vendor").mkdir()
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None


def test_laravel_rejects_nonregular_artisan_and_oversized_manifest(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "composer.json", '{"require": {"laravel/framework": "^10"}}')
    (root / "vendor").mkdir()
    (root / "artisan").mkdir()
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None
    (root / "artisan").rmdir()
    _write(root, "artisan", "<?php\n")
    (root / "composer.json").write_bytes(b" " * 1_048_577)
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None


def test_labels_and_in_repo_hints_do_not_authorize_laravel(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "sentinel.toml", '[[components]]\npath = "."\nframeworks = ["laravel"]\n')
    (root / "vendor").mkdir()
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None


def test_symlinked_and_nonregular_start_evidence_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("console.log('outside')\n", encoding="utf-8")
    (root / "server.js").symlink_to(outside)
    _write(root, "index.js", "console.log('inside')\n")
    assert plan_start(_component(root)) is None
    (root / "server.js").unlink()
    (root / "server.js").mkdir()
    assert plan_start(_component(root)) is None
    (root / "server.js").rmdir()
    (root / "index.js").unlink()
    (root / "index.js").symlink_to(outside)
    assert plan_start(_component(root)) is None


def test_laravel_rejects_symlinked_artisan_vendor_and_manifest(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    _write(outside, "composer.json", '{"require": {"laravel/framework": "^10"}}')
    _write(outside, "artisan", "<?php\n")
    (root / "composer.json").symlink_to(outside / "composer.json")
    (root / "artisan").symlink_to(outside / "artisan")
    (root / "vendor").symlink_to(outside, target_is_directory=True)
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None
    (root / "composer.json").unlink()
    _write(root, "composer.json", '{"require": {"laravel/framework": "^10"}}')
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None
    (root / "artisan").unlink()
    _write(root, "artisan", "<?php\n")
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is None


@pytest.mark.parametrize("framework", [Framework.NESTJS, Framework.WORDPRESS, Framework.RAILS,
                                       Framework.SPRING_BOOT, Framework.ASPNET_CORE, Framework.REACT])
def test_disallowed_frameworks_do_not_get_node_plan(tmp_path: Path, framework: Framework) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "server.js", "console.log('ready')\n")
    assert plan_start(_component(root, frameworks=(framework,))) is None


def test_typescript_only_does_not_get_node_plan(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "server.js", "console.log('ready')\n")
    assert plan_start(_component(root, languages=(Language.TYPESCRIPT,))) is None


def test_new_plans_do_not_invoke_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "server.js", "console.log('ready')\n")

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("planner launched a command")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    assert plan_start(_component(root)) is not None
    _write(root, "composer.json", '{"require": {"laravel/framework": "^10"}}')
    _write(root, "artisan", "<?php\n")
    (root / "vendor").mkdir()
    assert plan_start(_component(root, frameworks=(Framework.LARAVEL,))) is not None
