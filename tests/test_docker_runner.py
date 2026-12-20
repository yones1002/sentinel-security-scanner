"""Daemon-free lifecycle tests; the optional Docker test is explicitly marked."""

from __future__ import annotations

import dataclasses
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinel.config import Authorization, load_scan_config
from sentinel.errors import ScanFailure, UsageError
from sentinel.protocols import SandboxHandle, ScanContext, ScanMode
from sentinel.sandbox.docker_runner import (
    CleanupSupervisor,
    DockerLifecycleHandle,
    DockerRunner,
    image_references,
)
from sentinel.sandbox.spec import StartPlan, build_spec


class FakeContainer:
    def __init__(self) -> None:
        self.id = "container-id"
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
        self.id = "network-id"
        self.calls: list[str] = []
        self.remove_error = False
        self.removed = False
        self.attrs: dict[str, object] = {}

    def reload(self) -> None:
        pass

    def remove(self) -> None:
        self.calls.append("remove")
        if self.remove_error:
            raise RuntimeError("network removal failed")
        self.removed = True


class FakeClient:
    def __init__(self) -> None:
        self.container = FakeContainer()
        self.network = FakeNetwork()
        self.image_names: list[str] = []
        self.network_args: tuple[object, dict[str, object]] | None = None
        self.container_args: tuple[object, dict[str, object]] | None = None
        self.images = SimpleNamespace(get=self._get_image)
        self.networks = SimpleNamespace(create=self._create_network, get=self._get_network,
                                        list=lambda **_kw: [])
        self.containers = SimpleNamespace(create=self._create_container, get=self._get_container,
                                          list=lambda **_kw: [])
        self.on_create: object = None

    def version(self) -> dict[str, str]:
        return {"Version": "29.1.3"}

    def _get_image(self, name: str) -> object:
        self.image_names.append(name)
        return object()

    def _create_network(self, name: str, **kwargs: object) -> FakeNetwork:
        self.network_args = (name, kwargs)
        self.network.attrs = {
            "Labels": kwargs["labels"],
            "Driver": kwargs["driver"],
            "Internal": kwargs["internal"],
            "Options": kwargs["options"],
        }
        return self.network

    def _create_container(self, image: str, **kwargs: object) -> FakeContainer:
        self.container_args = (image, kwargs)
        self.container.attrs = {"Config": {"Labels": kwargs["labels"]}}
        if callable(self.on_create):
            self.on_create()
        return self.container

    def _get_network(self, name: str) -> FakeNetwork:
        if self.network_args is None or name not in (self.network_args[0], self.network.id) or self.network.removed:
            raise FakeNotFound()
        return self.network

    def _get_container(self, name: str) -> FakeContainer:
        if self.container_args is None or name not in (self.container_args[1]["name"], self.container.id) or self.container.status == "removed":
            raise FakeNotFound()
        return self.container


class FakeNotFound(Exception):
    response = SimpleNamespace(status_code=404)


class FakeConflict(Exception):
    response = SimpleNamespace(status_code=409)


@pytest.mark.parametrize(
    ("field", "reported"),
    [("Driver", "host"), ("Internal", False), ("Options", None), ("Options", {})],
)
def test_runner_refuses_unverified_network_policy(
    tmp_path: Path, field: str, reported: object, monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeClient()
    create = client.networks.create

    def changed_network(name: str, **kwargs: object) -> FakeNetwork:
        network = create(name, **kwargs)
        network.attrs[field] = reported
        return network

    monkeypatch.setattr(client.networks, "create", changed_network)
    with pytest.raises(ScanFailure, match="did not apply"):
        _runner(client).run(_spec(tmp_path))
    assert client.container_args is None
    assert client.network.removed


def _spec(tmp_path: Path, *, timeout_s: int = 2, scan_id: str = "scan-1"):
    root = tmp_path / "project"
    root.mkdir()
    ctx = ScanContext(
        scan_id=scan_id, mode=ScanMode.STATIC, target=root, url=None, url_host=None,
        pinned_address=None, started_at=datetime.now(UTC), components=(),
        config=load_scan_config(None, target=root, attested=True).config,
        authorization=Authorization(attested=True), work_dir=tmp_path,
    )
    return build_spec(ctx, StartPlan(("python", "-V"), "python", False), root=root, timeout_s=timeout_s)


def _runner(client: FakeClient, supervisor: CleanupSupervisor | None = None) -> DockerRunner:
    return DockerRunner(client, mount_factory=lambda **kwargs: kwargs, supervisor=supervisor)


@pytest.fixture
def fast_supervisor():
    supervisor = CleanupSupervisor(initial_delay=0.01, max_delay=0.02,
                                   attempts=3, retry_window=0.2)
    yield supervisor
    supervisor.shutdown(wait_s=0.05)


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
    while handle.cleanup_status != "cleaned" and time.monotonic() < deadline:
        time.sleep(0.01)
    assert handle.cleanup_status == "cleaned"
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
    handle.stop()
    assert handle.cleanup_status == "cleaned"
    assert any("container kill/inspect failed" in item for item in handle.cleanup_errors)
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
    assert client.container.calls.count("remove") >= 2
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
    assert client.network.calls.count("remove") >= 2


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


def test_kill_and_remove_failure_is_unconfirmed(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    client.container.kill_error = client.container.remove_error = True
    handle = _runner(client, fast_supervisor).run(_spec(tmp_path))
    with pytest.raises(ScanFailure, match="unconfirmed"):
        handle.stop()
    assert handle.cleanup_status == "unconfirmed"
    assert client.container.status == "running"
    assert client.network.removed
    assert handle.container_id == "container-id"
    assert handle.network_id == "network-id"
    assert len(client.container.calls) < 20
    client.container.kill_error = client.container.remove_error = False
    handle.stop()
    assert handle.cleanup_status == "cleaned"


def test_transient_removal_failure_retries_to_cleaned(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    original = client.container.remove
    attempts = 0

    def transient(*, force: bool) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("transient")
        original(force=force)

    client.container.remove = transient
    handle = _runner(client, fast_supervisor).run(_spec(tmp_path))
    handle.stop()
    assert attempts == 2
    assert handle.cleanup_status == "cleaned"
    assert any("transient" in error for error in handle.cleanup_errors)


def test_uncertain_create_is_reconciled_by_owned_name(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    client.on_create = lambda: (_ for _ in ()).throw(RuntimeError("response lost"))
    with pytest.raises(ScanFailure, match="sandbox could not be started"):
        _runner(client, fast_supervisor).run(_spec(tmp_path))
    assert client.container.status == "removed"
    assert client.network.removed


@pytest.mark.parametrize("resource", ["container", "network"])
def test_failed_create_without_visible_resource_is_unconfirmed(
    tmp_path: Path, fast_supervisor: CleanupSupervisor, resource: str,
) -> None:
    client = FakeClient()
    collection = client.containers if resource == "container" else client.networks

    def timed_out(*_args: object, **_kwargs: object) -> None:
        raise TimeoutError("create reply not received")

    collection.create = timed_out
    with pytest.raises(ScanFailure, match=rf"cleanup unconfirmed:.*{resource} creation"):
        _runner(client, fast_supervisor).run(_spec(tmp_path))
    if resource == "container":
        assert client.network.removed
    with pytest.raises(ScanFailure, match="capacity exhausted or unresolved"):
        DockerLifecycleHandle("next", time.monotonic() + 10, fast_supervisor)


def test_cleanup_retries_after_an_initial_negative_create_lookup(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    client.on_create = lambda: (_ for _ in ()).throw(TimeoutError("create reply lost"))
    get = client.containers.get
    lookups = 0

    def delayed_visibility(name: str) -> FakeContainer:
        nonlocal lookups
        lookups += 1
        if lookups == 1:
            raise FakeNotFound()
        return get(name)

    client.containers.get = delayed_visibility
    with pytest.raises(ScanFailure, match="sandbox could not be started"):
        _runner(client, fast_supervisor).run(_spec(tmp_path))
    assert lookups >= 2
    assert client.container.status == "removed"
    assert client.network.removed


def test_malformed_create_response_is_not_confirmed_absence(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    client.networks.create = lambda *_a, **_kw: {"unexpected": True}
    with pytest.raises(ScanFailure, match="cleanup unconfirmed.*network creation"):
        _runner(client, fast_supervisor).run(_spec(tmp_path))
    assert client.container_args is None


def test_daemon_404_for_known_removed_ids_confirms_absence(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    handle = _runner(client, fast_supervisor).run(_spec(tmp_path))
    client.container.status = "removed"
    client.network.removed = True
    queried: list[str] = []
    for collection in (client.containers, client.networks):
        original_get = collection.get

        def record(key: str, get=original_get) -> object:
            queried.append(key)
            return get(key)

        collection.get = record
    handle.stop()
    assert queried == ["container-id", "network-id"]
    assert handle.cleanup_status == "cleaned"
    assert "remove" not in client.container.calls
    assert "remove" not in client.network.calls


@pytest.mark.parametrize("lookup_error", [TimeoutError, ConnectionError, None])
def test_unknown_lookup_never_counts_as_confirmed_absence(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
    lookup_error: type[Exception] | None,
) -> None:
    client = FakeClient()
    handle = _runner(client, fast_supervisor).run(_spec(tmp_path))
    original_get = client.containers.get

    def unknown(_key: str) -> object:
        if lookup_error:
            raise lookup_error("no trustworthy reply")
        return {"unexpected": True}

    client.containers.get = unknown
    with pytest.raises(ScanFailure, match="cleanup unconfirmed") as failure:
        handle.stop()
    assert handle.cleanup_status == "unconfirmed"
    assert handle.container_id == "container-id"
    assert handle.network_id == "network-id"
    assert "sentinel-container-scan-1" in str(failure.value)
    assert "sentinel-scan-1" in str(failure.value)
    assert any("resource lookup failed" in error or "resource inspection invalid" in error
               for error in handle.cleanup_errors)
    assert client.container.status == "running"
    assert client.network.removed
    with pytest.raises(ScanFailure, match="capacity exhausted or unresolved"):
        DockerLifecycleHandle("next", time.monotonic() + 10, fast_supervisor)
    client.containers.get = original_get
    handle.stop()
    assert handle.cleanup_status == "cleaned"


def test_successful_remove_response_without_absence_is_unconfirmed(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    handle = _runner(client, fast_supervisor).run(_spec(tmp_path))
    original_remove = client.container.remove
    client.container.remove = lambda **_kwargs: None
    with pytest.raises(ScanFailure, match="container still present"):
        handle.stop()
    assert handle.cleanup_status == "unconfirmed"
    assert client.network.removed
    client.container.remove = original_remove
    handle.stop()
    assert handle.cleanup_status == "cleaned"


def test_late_resource_is_recovered_by_reaper_after_owner_exit(
    tmp_path: Path, fast_supervisor: CleanupSupervisor, monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeClient()
    attempted = None

    def lose_create_reply(name: str, **kwargs: object) -> None:
        nonlocal attempted
        attempted = (name, kwargs)
        raise TimeoutError("network create response lost")

    client.networks.create = lose_create_reply
    with pytest.raises(ScanFailure, match="cleanup unconfirmed.*network creation"):
        _runner(client, fast_supervisor).run(_spec(tmp_path))
    assert attempted is not None
    assert client.network.calls == []
    unresolved = fast_supervisor.shutdown(wait_s=0.1)
    assert any("network=sentinel-scan-1" in message for message in unresolved)

    name, kwargs = attempted
    late_network = client._create_network(name, **kwargs)
    late_network.attrs["Created"] = (datetime.now(UTC) - timedelta(seconds=700)).isoformat()
    foreign = FakeNetwork()
    foreign.attrs = {**late_network.attrs, "Labels": {}}
    client.networks.list = lambda **_kw: [foreign, late_network]
    monkeypatch.setattr("sentinel.sandbox.spec.pid_is_running", lambda _pid: False)
    DockerRunner.reap_leftovers(client)
    assert late_network.removed
    assert not foreign.removed


def test_uncertain_start_is_cleaned(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()

    def start_then_fail() -> None:
        client.container.status = "running"
        raise RuntimeError("start response lost")

    client.container.start = start_then_fail
    with pytest.raises(ScanFailure, match="sandbox could not be started"):
        _runner(client, fast_supervisor).run(_spec(tmp_path))
    assert client.container.status == "removed"
    assert client.network.removed


def test_pending_capacity_is_bounded(fast_supervisor: CleanupSupervisor) -> None:
    handles = [DockerLifecycleHandle(str(i), time.monotonic() + 100, fast_supervisor)
               for i in range(8)]
    with pytest.raises(ScanFailure, match="capacity"):
        DockerLifecycleHandle("ninth", time.monotonic() + 100, fast_supervisor)
    assert len(handles) == 8


def test_startup_slots_are_reserved_and_bounded(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    assert fast_supervisor.startup_slots.acquire(blocking=False)
    assert fast_supervisor.startup_slots.acquire(blocking=False)
    try:
        with pytest.raises(ScanFailure, match="startup capacity exhausted"):
            _runner(FakeClient(), fast_supervisor).run(_spec(tmp_path))
    finally:
        fast_supervisor.startup_slots.release()
        fast_supervisor.startup_slots.release()


def test_stalled_call_does_not_block_scheduler(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    original = client.container.remove

    def stalled(*, force: bool) -> None:
        time.sleep(0.15)
        original(force=force)

    client.container.remove = stalled
    handle = _runner(client, fast_supervisor).run(_spec(tmp_path, timeout_s=1))
    other = DockerLifecycleHandle("other", time.monotonic() + 0.02, fast_supervisor)
    other._creation_done()
    deadline = time.monotonic() + 0.3
    while not other.timed_out and time.monotonic() < deadline:
        time.sleep(0.005)
    assert other.timed_out
    handle.stop()
    assert len(fast_supervisor._workers) == 2


def test_blocked_cleanup_call_keeps_other_worker_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("sentinel.sandbox.docker_runner.STOP_WAIT_S", 1)
    supervisor = CleanupSupervisor(attempts=3, retry_window=0.5)
    entered = threading.Event()
    release = threading.Event()

    def blocked_remove(*, force: bool) -> None:
        entered.set()
        release.wait()
        FakeContainer.remove(first.container, force=force)

    first = FakeClient()
    second = FakeClient()
    (tmp_path / "first").mkdir()
    (tmp_path / "second").mkdir()
    first.container.remove = blocked_remove
    try:
        stuck = _runner(first, supervisor).run(_spec(tmp_path / "first", timeout_s=10))
        other = _runner(second, supervisor).run(
            _spec(tmp_path / "second", timeout_s=10, scan_id="second"),
        )
        with pytest.raises(ScanFailure, match="cleanup unconfirmed"):
            stuck.stop()
        assert entered.is_set() and not release.is_set()
        other.stop()
        assert other.cleanup_status == "cleaned"
        assert second.network.removed
        assert first.container.status != "removed"
    finally:
        release.set()
        assert not supervisor.shutdown(wait_s=1)


def test_reaper_continues_networks_after_container_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeClient()
    old = (datetime.now(UTC) - timedelta(seconds=700)).isoformat()
    labels = {"org.sentinel.managed": "true", "org.sentinel.pid": "42424242"}
    client.container.attrs = {"Created": old, "Config": {"Labels": labels}}
    client.network.attrs = {"Created": old, "Labels": labels}
    client.container.remove_error = True
    client.containers.list = lambda **_kw: [client.container]
    client.networks.list = lambda **_kw: [client.network]
    monkeypatch.setattr("sentinel.sandbox.spec.pid_is_running", lambda _pid: False)
    with pytest.raises(ScanFailure, match="leftovers unresolved"):
        DockerRunner.reap_leftovers(client)
    assert client.network.removed


def test_reaper_continues_after_container_listing_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeClient()
    old = (datetime.now(UTC) - timedelta(seconds=700)).isoformat()
    client.network.attrs = {"Created": old, "Labels": {
        "org.sentinel.managed": "true", "org.sentinel.pid": "42424242",
    }}
    client.containers.list = lambda **_kw: (_ for _ in ()).throw(RuntimeError("list failed"))
    client.networks.list = lambda **_kw: [client.network]
    monkeypatch.setattr("sentinel.sandbox.spec.pid_is_running", lambda _pid: False)
    with pytest.raises(ScanFailure, match="listing failed"):
        DockerRunner.reap_leftovers(client)
    assert client.network.removed


def test_conflicting_network_is_not_adopted(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    client.networks.create = lambda *_a, **_kw: (_ for _ in ()).throw(FakeConflict())
    with pytest.raises(ScanFailure, match="sandbox could not be started"):
        _runner(client, fast_supervisor).run(_spec(tmp_path))
    assert client.network.calls == []


def test_late_resource_reactivates_exhausted_cleanup(
    fast_supervisor: CleanupSupervisor,
) -> None:
    handle = DockerLifecycleHandle("late", time.monotonic() + 0.01, fast_supervisor)
    deadline = time.monotonic() + 0.3
    while handle.cleanup_status != "unconfirmed" and time.monotonic() < deadline:
        time.sleep(0.005)
    assert handle.cleanup_status == "unconfirmed"
    client = FakeClient()
    network = client.networks.create(handle.network_name, labels={
        "org.sentinel.managed": "true", "org.sentinel.scan_id": handle.scan_id,
        "org.sentinel.pid": handle._owner_pid,
    }, driver="bridge", internal=True, options={})
    handle._set_client(client)
    handle._attach_network(network)
    handle._creation_done()
    deadline = time.monotonic() + 0.3
    while handle.cleanup_status != "cleaned" and time.monotonic() < deadline:
        time.sleep(0.005)
    assert handle.cleanup_status == "cleaned"
    assert network.removed


def test_shutdown_workers_wait_until_final_cleanup_is_queued(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    supervisor = CleanupSupervisor()
    client = FakeClient()
    handle = _runner(client, supervisor).run(_spec(tmp_path, timeout_s=10))
    reached_enqueue = threading.Event()
    release_enqueue = threading.Event()
    original_put = supervisor._queue.put_nowait
    outcome: list[tuple[str, ...]] = []

    def delayed_put(item: DockerLifecycleHandle) -> None:
        reached_enqueue.set()
        if not release_enqueue.wait(timeout=3):
            raise AssertionError("test never released the final enqueue")
        original_put(item)

    monkeypatch.setattr(supervisor._queue, "put_nowait", delayed_put)
    shutdown = threading.Thread(target=lambda: outcome.append(supervisor.shutdown(wait_s=0.5)))
    shutdown.start()
    try:
        assert reached_enqueue.wait(timeout=2)
        for worker in supervisor._workers:
            worker.join(timeout=0.3)
    finally:
        release_enqueue.set()
        shutdown.join(timeout=2)
    assert not shutdown.is_alive()
    assert outcome == [()]
    assert handle.cleanup_status == "cleaned"
    assert client.container.status == "removed"
    assert client.network.removed


def test_shutdown_reports_unresolved(
    tmp_path: Path, fast_supervisor: CleanupSupervisor,
) -> None:
    client = FakeClient()
    client.container.kill_error = client.container.remove_error = True
    handle = _runner(client, fast_supervisor).run(_spec(tmp_path))
    unresolved = fast_supervisor.shutdown(wait_s=0.1)
    assert unresolved and "scan-1" in unresolved[0]
    assert "container-id" in unresolved[0]
    assert handle.cleanup_status == "unconfirmed"


@pytest.mark.docker
def test_daemon_network_has_no_default_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest,
) -> None:
    """Opt-in daemon probe; requires an operator-provided local pinned image."""

    if request.config.getoption("-m") != "docker":
        pytest.skip("run separately with pytest -m docker")
    docker = pytest.importorskip("docker")

    try:
        client = docker.from_env()
        client.ping()
    except docker.errors.DockerException:
        pytest.skip("Docker daemon is unavailable")
    assert tuple(int(part) for part in client.version()["Version"].split(".")[:3]) >= (28, 0, 0)
    image = image_references()["python"]
    try:
        client.images.get(image)
    except docker.errors.ImageNotFound:
        pytest.skip("approved pinned Python image is not locally available")
    scan_id = "test-" + uuid.uuid4().hex
    labels = {"label": f"org.sentinel.scan_id={scan_id}"}
    monkeypatch.setattr(DockerRunner, "reap_leftovers", staticmethod(lambda _client: None))
    spec = _spec(tmp_path, timeout_s=15, scan_id=scan_id)
    spec = dataclasses.replace(
        spec,
        command=("python", "-c", "import time; time.sleep(8)"),
    )
    handle = DockerRunner(client, mount_factory=docker.types.Mount).run(spec)
    try:
        containers = client.containers.list(filters=labels)
        assert len(containers) == 1
        container = containers[0]
        container.reload()
        assert not container.attrs["NetworkSettings"]["Ports"]
        network = client.networks.get(spec.network_name)
        assert network.attrs["Driver"] == "bridge"
        assert network.attrs["Internal"] is True
        for version in ("ipv4", "ipv6"):
            assert network.attrs["Options"][f"com.docker.network.bridge.gateway_mode_{version}"] == (
                "isolated"
            )
        probe = """
from pathlib import Path
routes = Path('/proc/net/route').read_text().splitlines()[1:]
assert all(row.split()[1] != '00000000' for row in routes)
"""
        result = container.exec_run(["python", "-c", probe])
        assert result.exit_code == 0, result.output.decode(errors="replace")
    finally:
        handle.stop()
    assert not client.containers.list(filters=labels)
    assert not client.networks.list(filters=labels)
