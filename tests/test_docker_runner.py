"""Daemon-free lifecycle tests; the optional Docker test is explicitly marked."""

from __future__ import annotations

import dataclasses
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinel.config import Authorization, load_scan_config
from sentinel.errors import ScanFailure, UsageError
from sentinel.protocols import SandboxHandle, ScanContext, ScanMode
from sentinel.sandbox.docker_runner import DockerRunner, image_references
from sentinel.sandbox.spec import StartPlan, build_spec


class FakeContainer:
    def __init__(self) -> None:
        self.status = "created"
        self.calls: list[str] = []
        self.kill_error = False
        self.remove_error = False
        self.attrs: dict[str, object] = {}

    def start(self) -> None:
        self.calls.append("start")
        self.status = "running"

    def reload(self) -> None:
        self.calls.append("reload")

    def kill(self) -> None:
        self.calls.append("kill")
        if self.kill_error:
            raise RuntimeError("kill failed")
        self.status = "exited"

    def remove(self, *, force: bool) -> None:
        assert force is True
        self.calls.append("remove")
        if self.remove_error:
            raise RuntimeError("remove failed")
        self.status = "removed"


class FakeNetwork:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.remove_error = False
        self.attrs: dict[str, object] = {}

    def remove(self) -> None:
        self.calls.append("remove")
        if self.remove_error:
            raise RuntimeError("network removal failed")


class FakeClient:
    def __init__(self) -> None:
        self.container = FakeContainer()
        self.network = FakeNetwork()
        self.image_names: list[str] = []
        self.network_args: tuple[object, dict[str, object]] | None = None
        self.container_args: tuple[object, dict[str, object]] | None = None
        self.images = SimpleNamespace(get=self._get_image)
        self.networks = SimpleNamespace(create=self._create_network, list=lambda **_kw: [])
        self.containers = SimpleNamespace(create=self._create_container, list=lambda **_kw: [])
        self.on_create: object = None

    def version(self) -> dict[str, str]:
        return {"Version": "29.1.3"}

    def _get_image(self, name: str) -> object:
        self.image_names.append(name)
        return object()

    def _create_network(self, name: str, **kwargs: object) -> FakeNetwork:
        self.network_args = (name, kwargs)
        return self.network

    def _create_container(self, image: str, **kwargs: object) -> FakeContainer:
        self.container_args = (image, kwargs)
        if callable(self.on_create):
            self.on_create()
        return self.container


def _spec(tmp_path: Path, *, timeout_s: int = 2):
    root = tmp_path / "project"
    root.mkdir()
    ctx = ScanContext(
        scan_id="scan-1", mode=ScanMode.STATIC, target=root, url=None, url_host=None,
        pinned_address=None, started_at=datetime.now(UTC), components=(),
        config=load_scan_config(None, target=root, attested=True).config,
        authorization=Authorization(attested=True), work_dir=tmp_path,
    )
    return build_spec(ctx, StartPlan(("python", "-V"), "python", False), root=root, timeout_s=timeout_s)


def _runner(client: FakeClient) -> DockerRunner:
    return DockerRunner(client, mount_factory=lambda **kwargs: kwargs)


def test_images_are_exact_approved_index_digests() -> None:
    assert image_references() == {
        "python": "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
        "php": "php@sha256:f1ff1ba29b90550ca0b69aa6d97ed2bcf40fb109fbf2ecad9817dad524a816e8",
        "node": "node@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31",
    }


def test_run_uses_one_isolated_network_and_no_ports(tmp_path: Path) -> None:
    client = FakeClient()
    spec = _spec(tmp_path)
    handle = _runner(client).run(spec)
    assert isinstance(handle, SandboxHandle)
    assert handle.scan_id == "scan-1"
    assert not hasattr(handle, "base_url")
    assert handle.timed_out is False
    assert client.image_names == [image_references()["python"]]
    name, network = client.network_args or (None, {})
    assert name == "sentinel-scan-1"
    assert network["driver"] == "bridge"
    assert network["internal"] is True
    assert network["options"] == {
        "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
        "com.docker.network.bridge.gateway_mode_ipv6": "isolated",
    }
    assert network["labels"] == dict(spec.labels)
    image, container = client.container_args or (None, {})
    assert image == image_references()["python"]
    assert "ports" not in container
    assert "publish_all_ports" not in container
    assert container["network"] == name
    assert container["command"] == list(spec.command)
    assert container["user"] == "65534:65534"
    assert container["read_only"] is True
    assert container["privileged"] is False
    assert container["cap_drop"] == ["ALL"]
    assert container["cap_add"] == []
    assert container["security_opt"] == ["no-new-privileges:true"]
    assert container["mem_limit"] == container["memswap_limit"] == "512m"
    assert container["nano_cpus"] == 1_000_000_000
    assert container["pids_limit"] == 256
    assert container["tmpfs"] == {"/tmp": "rw,nosuid,nodev,noexec,size=128m"}
    assert container["mounts"] == [{
        "target": "/workspace", "source": spec.mounts[0].source,
        "type": "bind", "read_only": True,
    }]
    handle.stop()
    assert client.container.calls[-2:] == ["kill", "remove"]
    assert client.network.calls == ["remove"]


def test_watchdog_enforces_timeout_after_return(tmp_path: Path) -> None:
    client = FakeClient()
    handle = _runner(client).run(_spec(tmp_path, timeout_s=1))
    deadline = time.monotonic() + 2
    while not handle.timed_out and time.monotonic() < deadline:
        time.sleep(0.01)
    assert handle.timed_out is True
    assert client.container.status == "removed"
    assert client.network.calls == ["remove"]
    handle.stop()


def test_explicit_and_repeated_stop_is_safe(tmp_path: Path) -> None:
    client = FakeClient()
    handle = _runner(client).run(_spec(tmp_path, timeout_s=1))
    handle.stop()
    handle.stop()
    time.sleep(0.01)
    assert handle.timed_out is False
    assert client.container.calls.count("remove") == 1
    assert client.network.calls == ["remove"]


def test_kill_failure_still_forces_removal_and_removes_network(tmp_path: Path) -> None:
    client = FakeClient()
    client.container.kill_error = True
    handle = _runner(client).run(_spec(tmp_path))
    with pytest.raises(ScanFailure, match="container kill failed"):
        handle.stop()
    assert client.container.calls[-2:] == ["kill", "remove"]
    assert client.network.calls == ["remove"]
    handle.stop()


def test_container_remove_failure_still_attempts_network_removal(tmp_path: Path) -> None:
    client = FakeClient()
    client.container.remove_error = True
    handle = _runner(client).run(_spec(tmp_path))
    with pytest.raises(ScanFailure, match="container removal failed"):
        handle.stop()
    assert client.network.calls == ["remove"]
    client.container.remove_error = False
    handle.stop()
    assert client.container.calls.count("remove") == 2
    assert client.network.calls == ["remove"]


def test_network_remove_failure_retries_without_repeating_container_removal(tmp_path: Path) -> None:
    client = FakeClient()
    client.network.remove_error = True
    handle = _runner(client).run(_spec(tmp_path))
    with pytest.raises(ScanFailure, match="network removal failed"):
        handle.stop()
    client.network.remove_error = False
    handle.stop()
    assert client.container.calls.count("remove") == 1
    assert client.network.calls == ["remove", "remove"]


def test_timeout_during_container_creation_cleans_everything(tmp_path: Path) -> None:
    client = FakeClient()
    client.on_create = lambda: time.sleep(1.05)
    with pytest.raises(ScanFailure, match="sandbox timed out"):
        _runner(client).run(_spec(tmp_path, timeout_s=1))
    assert client.container.calls.count("remove") == 1
    assert client.network.calls.count("remove") >= 1


def test_concurrent_stop_and_timeout_do_not_duplicate_removal(tmp_path: Path) -> None:
    client = FakeClient()
    handle = _runner(client).run(_spec(tmp_path, timeout_s=1))
    time.sleep(0.95)
    handle.stop()
    time.sleep(0.1)
    assert client.container.calls.count("remove") == 1
    assert client.network.calls.count("remove") == 1


def test_invalid_spec_is_rejected_before_daemon_calls(tmp_path: Path) -> None:
    client = FakeClient()
    spec = _spec(tmp_path)
    with pytest.raises(UsageError):
        _runner(client).run(dataclasses.replace(spec, gateway_mode_ipv4=None))
    with pytest.raises(UsageError):
        _runner(client).run(dataclasses.replace(spec, extra_hosts=("host.docker.internal:host-gateway",)))
    with pytest.raises(UsageError):
        _runner(client).run(dataclasses.replace(spec, privileged=True))
    assert client.network_args is None
    assert client.container_args is None


def test_reap_only_old_dead_labeled_resources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient()
    old = (datetime.now(UTC) - timedelta(seconds=700)).isoformat()
    labels = {"org.sentinel.managed": "true", "org.sentinel.pid": "42424242"}
    client.container.attrs = {"Created": old, "Config": {"Labels": labels}}
    client.network.attrs = {"Created": old, "Labels": labels}
    client.containers.list = lambda **_kw: [client.container]
    client.networks.list = lambda **_kw: [client.network]
    monkeypatch.setattr("sentinel.sandbox.spec.pid_is_running", lambda _pid: False)
    DockerRunner.reap_leftovers(client)
    assert client.container.calls == ["remove"]
    assert client.network.calls == ["remove"]


@pytest.mark.docker
def test_daemon_network_has_no_default_route(tmp_path: Path) -> None:
    """Opt-in daemon probe; requires an operator-provided local pinned image."""

    docker = pytest.importorskip("docker")

    client = docker.from_env()
    try:
        client.ping()
    except docker.errors.DockerException:
        pytest.skip("Docker daemon is unavailable")
    assert tuple(int(part) for part in client.version()["Version"].split(".")[:3]) >= (28, 0, 0)
    image = image_references()["python"]
    try:
        client.images.get(image)
    except docker.errors.ImageNotFound:
        pytest.skip("approved pinned Python image is not locally available")
    spec = _spec(tmp_path, timeout_s=10)
    spec = dataclasses.replace(
        spec,
        command=("python", "-c", "import time; time.sleep(8)"),
    )
    handle = DockerRunner(client, mount_factory=docker.types.Mount).run(spec)
    try:
        containers = client.containers.list(filters={"label": "org.sentinel.scan_id=scan-1"})
        assert len(containers) == 1
        container = containers[0]
        container.reload()
        assert not container.attrs["NetworkSettings"]["Ports"]
        gateway = container.attrs["NetworkSettings"]["Networks"][spec.network_name]["Gateway"]
        targets = ["169.254.169.254", *([gateway] if gateway else [])]
        probe = f"""
import socket
from pathlib import Path
routes = Path('/proc/net/route').read_text().splitlines()[1:]
assert all(row.split()[1] != '00000000' for row in routes)
for host in {targets!r}:
    with socket.socket() as connection:
        connection.settimeout(1)
        try:
            connection.connect((host, 80))
        except (OSError, TimeoutError):
            continue
        raise AssertionError(f'connected to {{host}}')
"""
        result = container.exec_run(["python", "-c", probe])
        assert result.exit_code == 0, result.output.decode(errors="replace")
    finally:
        handle.stop()
    assert not client.containers.list(filters={"label": "org.sentinel.scan_id=scan-1"})
    assert not client.networks.list(filters={"label": "org.sentinel.scan_id=scan-1"})
