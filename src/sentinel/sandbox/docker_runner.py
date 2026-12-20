"""Docker lifecycle only. No published ports or HTTP session are created here."""

from __future__ import annotations

import atexit
import os
import re
import sys
import threading
import time
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from queue import Empty, Full, Queue
from typing import Any, Literal

from sentinel.errors import ScanFailure, UsageError
from sentinel.protocols import SandboxHandle, ScanContext
from sentinel.sandbox.policy import (
    checked_root,
    resolve_mem_limit,
    resolve_nano_cpus,
    resolve_pids_limit,
    resolve_timeout_s,
    resolve_tmpfs_size,
    tmpfs_options,
)
from sentinel.sandbox.spec import (
    IMAGE_FAMILIES,
    MINIMUM_ENGINE_VERSION,
    ContainerSpec,
    StartPlan,
    build_spec,
    should_reap,
)

_DIGEST = re.compile(r"^[a-z][a-z0-9_-]*@sha256:[0-9a-f]{64}$")
_GATEWAY_OPTIONS = {
    "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
    "com.docker.network.bridge.gateway_mode_ipv6": "isolated",
}
_LABELS = ("org.sentinel.managed", "org.sentinel.scan_id", "org.sentinel.pid")
CleanupStatus = Literal["running", "cleanup_pending", "cleaned", "unconfirmed"]
MAX_PENDING = 8
STARTUP_OPERATIONS = 2
CLEANUP_OPERATIONS = 2
SDK_TIMEOUT_S = 5
STOP_WAIT_S = 30
RETRY_INITIAL_S = 0.5
RETRY_MAX_S = 5
RETRY_ATTEMPTS = 8
RETRY_WINDOW_S = 180
_SUPERVISOR: CleanupSupervisor | None = None
_SUPERVISOR_LOCK = threading.Lock()


def image_references() -> dict[str, str]:
    """Read and validate the trusted, packaged multi-platform image index."""

    try:
        data = tomllib.loads(files("sentinel.sandbox").joinpath("images.toml").read_text())
        images = data["images"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
        raise ScanFailure("sandbox image index is unavailable or invalid") from exc
    if not isinstance(images, dict) or set(images) != set(IMAGE_FAMILIES):
        raise ScanFailure("sandbox image index has unexpected keys")
    for key, reference in images.items():
        family = IMAGE_FAMILIES[key].split(":", 1)[0]
        if not isinstance(reference, str) or not _DIGEST.fullmatch(reference):
            raise ScanFailure(f"sandbox image reference is invalid: {key}")
        if not reference.startswith(f"{family}@sha256:"):
            raise ScanFailure(f"sandbox image family is invalid: {key}")
    return images


class DockerLifecycleHandle:
    """Observable lifecycle; the supervisor owns deadline and cleanup attempts."""

    def __init__(self, scan_id: str, deadline: float, supervisor: CleanupSupervisor) -> None:
        self.scan_id = scan_id
        self.container_name = f"sentinel-container-{scan_id}"
        self.network_name = f"sentinel-{scan_id}"
        self._deadline = deadline
        self._supervisor = supervisor
        self._lock = threading.Condition()
        self._container: Any | None = None
        self._network: Any | None = None
        self._client: Any | None = None
        self._container_id: str | None = None
        self._network_id: str | None = None
        self._owner_pid = str(os.getpid())
        self._ignore_container_name = False
        self._ignore_network_name = False
        self._timed_out = False
        self._status: CleanupStatus = "running"
        self._errors: tuple[str, ...] = ()
        self._creating = True
        self._attempts = 0
        self._cleanup_started: float | None = None
        self._next_attempt = deadline
        self._inflight = False
        supervisor.register(self)

    @property
    def timed_out(self) -> bool:
        with self._lock:
            return self._timed_out

    @property
    def cleanup_status(self) -> CleanupStatus:
        with self._lock:
            return self._status

    @property
    def cleanup_errors(self) -> tuple[str, ...]:
        with self._lock:
            return self._errors

    @property
    def container_id(self) -> str | None:
        with self._lock:
            return self._container_id

    @property
    def network_id(self) -> str | None:
        with self._lock:
            return self._network_id

    def _set_client(self, client: Any) -> None:
        with self._lock:
            self._client = client
        self._supervisor.wake()

    def _attach_network(self, network: Any) -> None:
        with self._lock:
            self._network = network
            self._network_id = getattr(network, "id", None)
            self._reactivate_after_late_resource()
        self._supervisor.wake()

    def _attach_container(self, container: Any) -> None:
        with self._lock:
            self._container = container
            self._container_id = getattr(container, "id", None)
            self._reactivate_after_late_resource()
        self._supervisor.wake()

    def _reactivate_after_late_resource(self) -> None:
        if self._status == "unconfirmed":
            self._status = "cleanup_pending"
            self._attempts = 0
            self._cleanup_started = time.monotonic()
            self._next_attempt = self._cleanup_started

    def _creation_done(self) -> None:
        with self._lock:
            self._creating = False
            self._reactivate_after_late_resource()
            if self._status == "cleanup_pending":
                self._next_attempt = time.monotonic()
        self._supervisor.wake()

    def _expired(self) -> bool:
        with self._lock:
            if time.monotonic() >= self._deadline:
                self._timed_out = True
                if self._status == "running":
                    self._status = "cleanup_pending"
                    self._cleanup_started = time.monotonic()
                    self._next_attempt = self._cleanup_started
        self._supervisor.wake()
        return self.timed_out

    def stop(self) -> None:
        with self._lock:
            if self._status == "cleaned":
                return
            if self._status == "unconfirmed":
                self._attempts = 0
                self._cleanup_started = time.monotonic()
                self._status = "cleanup_pending"
            elif self._status == "running":
                self._status = "cleanup_pending"
                self._cleanup_started = time.monotonic()
            self._next_attempt = time.monotonic()
        self._supervisor.wake()
        until = time.monotonic() + STOP_WAIT_S
        with self._lock:
            while self._status not in ("cleaned", "unconfirmed"):
                remaining = until - time.monotonic()
                if remaining <= 0:
                    break
                self._lock.wait(remaining)
            if self._status != "cleaned":
                raise ScanFailure(
                    f"sandbox cleanup {self._status}: {self.scan_id}: " + "; ".join(self._errors)
                )


class CleanupSupervisor:
    """One fixed scheduler and two cleanup workers; startup has two reserved slots."""

    def __init__(self, *, initial_delay: float = RETRY_INITIAL_S,
                 max_delay: float = RETRY_MAX_S, attempts: int = RETRY_ATTEMPTS,
                 retry_window: float = RETRY_WINDOW_S) -> None:
        self._cv = threading.Condition()
        self._handles: dict[str, DockerLifecycleHandle] = {}
        self._queue: Queue[DockerLifecycleHandle] = Queue(maxsize=MAX_PENDING)
        self._closed = False
        self._initial_delay = initial_delay
        self._max_delay = max_delay
        self._max_attempts = attempts
        self._retry_window = retry_window
        self.startup_slots = threading.BoundedSemaphore(STARTUP_OPERATIONS)
        self._scheduler = threading.Thread(target=self._schedule, name="sentinel-cleanup-scheduler", daemon=True)
        self._workers = [threading.Thread(target=self._worker, name=f"sentinel-cleanup-{n}", daemon=True)
                         for n in range(CLEANUP_OPERATIONS)]
        self._scheduler.start()
        for worker in self._workers:
            worker.start()

    def register(self, handle: DockerLifecycleHandle) -> None:
        with self._cv:
            if self._closed or len(self._handles) >= MAX_PENDING or any(
                h.cleanup_status == "unconfirmed" for h in self._handles.values()
            ):
                raise ScanFailure("sandbox cleanup capacity exhausted or unresolved")
            if handle.scan_id in self._handles:
                raise ScanFailure("sandbox scan id already active")
            self._handles[handle.scan_id] = handle
            self._cv.notify_all()

    def wake(self) -> None:
        with self._cv:
            self._cv.notify_all()

    def _schedule(self) -> None:
        while True:
            with self._cv:
                if self._closed:
                    return
                handles = tuple(self._handles.values())
            now = time.monotonic()
            next_due: float | None = None
            for handle in handles:
                with handle._lock:
                    if handle._status == "running" and now >= handle._deadline:
                        handle._timed_out = True
                        handle._status = "cleanup_pending"
                        handle._cleanup_started = now
                        handle._next_attempt = now
                        handle._lock.notify_all()
                    if (handle._status == "cleanup_pending" and
                            handle._cleanup_started is not None and
                            now - handle._cleanup_started >= self._retry_window):
                        handle._status = "unconfirmed"
                        handle._lock.notify_all()
                    if handle._status == "running":
                        due = handle._deadline
                    elif handle._status == "cleanup_pending" and not handle._inflight:
                        due = min(handle._next_attempt,
                                  (handle._cleanup_started or now) + self._retry_window)
                        if due <= now:
                            try:
                                self._queue.put_nowait(handle)
                            except Full:
                                due = now + 0.05
                            else:
                                handle._inflight = True
                                continue
                    elif handle._status == "cleanup_pending":
                        due = (handle._cleanup_started or now) + self._retry_window
                    else:
                        continue
                next_due = due if next_due is None else min(next_due, due)
            with self._cv:
                self._cv.wait(timeout=max(0.01, min(0.25, next_due - time.monotonic()))
                              if next_due is not None else 0.25)

    def _worker(self) -> None:
        while True:
            try:
                handle = self._queue.get(timeout=0.1)
            except Empty:
                with self._cv:
                    if self._closed:
                        return
                continue
            try:
                self._attempt(handle)
            except Exception as exc:  # noqa: BLE001 - a worker must not abandon its handle
                with handle._lock:
                    handle._errors = tuple(dict.fromkeys((*handle._errors,
                                                          f"cleanup worker failed: {exc}")))
                    handle._attempts += 1
                    handle._status = "unconfirmed" if handle._attempts >= self._max_attempts else "cleanup_pending"
                    handle._next_attempt = time.monotonic() + self._initial_delay
                    handle._inflight = False
                    handle._lock.notify_all()
            finally:
                self._queue.task_done()
                self.wake()

    def _attempt(self, handle: DockerLifecycleHandle) -> None:
        with handle._lock:
            client = handle._client
            container = handle._container
            network = handle._network
            creating = handle._creating
            ignore_container = handle._ignore_container_name
            ignore_network = handle._ignore_network_name
        errors: list[str] = []
        container_absent = client is None and container is None and not creating
        network_absent = client is None and network is None and not creating
        if client is not None:
            if ignore_container:
                container_absent = True
            else:
                container, container_absent = _locate(
                    client.containers, handle.container_name, container,
                    handle.scan_id, handle._owner_pid, errors,
                )
            if ignore_network:
                network_absent = True
            else:
                network, network_absent = _locate(
                    client.networks, handle.network_name, network,
                    handle.scan_id, handle._owner_pid, errors,
                )
        if container is not None:
            try:
                container.reload()
                if container.status == "running":
                    container.kill()
            except Exception as exc:  # noqa: BLE001 - attempt forced removal regardless
                errors.append(f"container kill/inspect failed: {exc}")
            try:
                container.remove(force=True)
            except Exception as exc:  # noqa: BLE001 - network cleanup must still run
                errors.append(f"container removal failed: {exc}")
            else:
                container_absent = True
        if network is not None:
            try:
                network.remove()
            except Exception as exc:  # noqa: BLE001 - retain resource for retry
                errors.append(f"network removal failed: {exc}")
            else:
                network_absent = True
        with handle._lock:
            handle._attempts += 1
            handle._errors = tuple(dict.fromkeys((*handle._errors, *errors)))
            if container is not None and getattr(container, "id", None) is not None:
                handle._container_id = container.id
            if network is not None and getattr(network, "id", None) is not None:
                handle._network_id = network.id
            if container_absent:
                handle._container = None
            if network_absent:
                handle._network = None
            if container_absent and network_absent and not handle._creating:
                handle._status = "cleaned"
            elif (handle._status == "unconfirmed" or
                  handle._attempts >= self._max_attempts or
                  (handle._cleanup_started is not None and
                   time.monotonic() - handle._cleanup_started >= self._retry_window)):
                handle._status = "unconfirmed"
            else:
                delay = min(self._max_delay, self._initial_delay * 2 ** (handle._attempts - 1))
                handle._next_attempt = time.monotonic() + delay
            handle._inflight = False
            handle._lock.notify_all()
            cleaned = handle._status == "cleaned"
        if cleaned:
            with self._cv:
                self._handles.pop(handle.scan_id, None)
                self._cv.notify_all()

    def shutdown(self, wait_s: float = STOP_WAIT_S) -> tuple[str, ...]:
        with self._cv:
            self._closed = True
            handles = tuple(self._handles.values())
            self._cv.notify_all()
        for handle in handles:
            with handle._lock:
                if handle._status in ("running", "unconfirmed"):
                    handle._status = "cleanup_pending"
                    handle._attempts = 0
                    handle._cleanup_started = time.monotonic()
                if not handle._inflight and handle._status == "cleanup_pending":
                    handle._inflight = True
                    try:
                        self._queue.put_nowait(handle)
                    except Full:
                        handle._inflight = False
        until = time.monotonic() + wait_s
        while time.monotonic() < until:
            with self._cv:
                if not self._handles:
                    break
            time.sleep(0.05)
        unresolved: list[str] = []
        for handle in handles:
            with handle._lock:
                if handle._status != "cleaned":
                    handle._status = "unconfirmed"
                    handle._lock.notify_all()
                    unresolved.append(
                        f"{handle.scan_id} container={handle._container_id} "
                        f"network={handle._network_id} errors={handle._errors}"
                    )
        return tuple(unresolved)


def _locate(collection: Any, name: str, known: Any | None, scan_id: str, owner_pid: str,
            errors: list[str]) -> tuple[Any | None, bool]:
    """Reconcile by deterministic name; never remove a foreign resource."""
    get = getattr(collection, "get", None)
    if get is None:
        return known, known is None
    try:
        found = get(name)
    except Exception as exc:  # noqa: BLE001 - an uncertain response cannot prove absence
        if _is_missing(exc):
            return None, True
        errors.append(f"resource lookup failed: {exc}")
        return known, False
    attrs = getattr(found, "attrs", None)
    if not isinstance(attrs, dict):
        errors.append(f"resource inspection invalid: {name}")
        return known, False
    config = attrs.get("Config") or {}
    labels = attrs.get("Labels") or (config.get("Labels") if isinstance(config, dict) else None) or {}
    if not isinstance(labels, dict):
        errors.append(f"resource labels invalid: {name}")
        return known, False
    if (labels.get("org.sentinel.managed") != "true" or
            labels.get("org.sentinel.scan_id") != scan_id or
            labels.get("org.sentinel.pid") != owner_pid):
        errors.append(f"resource ownership mismatch: {name}")
        return None, False
    return found, False


def _is_missing(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    return getattr(response, "status_code", None) == 404


class DockerRunner:
    """Start a locally available pinned image on one isolated per-scan bridge."""

    def __init__(self, client: Any | None = None, mount_factory: Callable[..., Any] | None = None,
                 supervisor: CleanupSupervisor | None = None):
        self._client = client
        self._mount_factory = mount_factory
        self._supervisor = supervisor

    def build_spec(self, ctx: ScanContext, plan: StartPlan) -> ContainerSpec:
        if ctx.target is None:
            raise UsageError("sandbox requires a local target")
        return build_spec(ctx, plan, root=ctx.target)

    def run(self, spec: ContainerSpec) -> SandboxHandle:
        _validate_spec(spec)
        key = next(key for key, family in IMAGE_FAMILIES.items() if family == spec.image)
        image = image_references()[key]
        labels = dict(spec.labels)
        supervisor = self._supervisor or _global_supervisor()
        if not supervisor.startup_slots.acquire(blocking=False):
            raise ScanFailure("sandbox startup capacity exhausted")
        try:
            return self._run_with_slot(spec, image, labels, supervisor)
        finally:
            supervisor.startup_slots.release()

    def _run_with_slot(self, spec: ContainerSpec, image: str, labels: dict[str, str],
                       supervisor: CleanupSupervisor) -> SandboxHandle:
        handle = DockerLifecycleHandle(labels["org.sentinel.scan_id"],
                                       time.monotonic() + spec.timeout_s, supervisor)
        try:
            client, mount_factory = self._get_client_and_mount(spec.timeout_s)
            handle._set_client(client)
            _check_engine(client)
            self._check_timeout(handle)
            self.reap_leftovers(client)
            self._check_timeout(handle)
            try:
                client.images.get(image)
            except Exception as exc:
                raise ScanFailure("base image not present locally; Sentinel does not pull during a scan") from exc
            self._check_timeout(handle)
            try:
                network = client.networks.create(
                    spec.network_name, driver="bridge", internal=True, labels=labels,
                    options=dict(_GATEWAY_OPTIONS), check_duplicate=True,
                )
            except Exception as exc:
                if _is_conflict(exc):
                    with handle._lock:
                        handle._ignore_network_name = True
                raise
            handle._attach_network(network)
            self._check_timeout(handle)
            _verify_network_policy(network)
            self._check_timeout(handle)
            mount = spec.mounts[0]
            try:
                container = client.containers.create(
                    image,
                    name=handle.container_name,
                    command=list(spec.command),
                    network=spec.network_name,
                    mounts=[mount_factory(target=mount.target, source=mount.source,
                                          type="bind", read_only=True)],
                    environment=dict(spec.env), labels=labels, user=spec.user,
                    working_dir=spec.working_dir, read_only=True,
                    cap_drop=list(spec.cap_drop), cap_add=[],
                    security_opt=list(spec.security_opt), privileged=False,
                    mem_limit=spec.mem_limit, memswap_limit=spec.memswap_limit,
                    nano_cpus=spec.nano_cpus, pids_limit=spec.pids_limit,
                    tmpfs={"/tmp": spec.tmpfs}, detach=True, auto_remove=False,
                )
            except Exception as exc:
                if _is_conflict(exc):
                    with handle._lock:
                        handle._ignore_container_name = True
                raise
            handle._attach_container(container)
            self._check_timeout(handle)
            container.start()
            self._check_timeout(handle)
            handle._creation_done()
            return handle
        except Exception as exc:
            handle._creation_done()
            try:
                handle.stop()
            except ScanFailure as cleanup_exc:
                raise ScanFailure(str(cleanup_exc)) from exc
            if isinstance(exc, (ScanFailure, UsageError)):
                raise
            raise ScanFailure("sandbox could not be started") from exc

    def _get_client_and_mount(self, timeout_s: int) -> tuple[Any, Callable[..., Any]]:
        if self._client is not None:
            if self._mount_factory is None:
                raise UsageError("injected Docker client requires a mount factory")
            return self._client, self._mount_factory
        try:
            import docker  # Only this module imports the optional SDK.
        except ImportError as exc:
            raise UsageError("install sentinel[dast] for Docker sandbox support") from exc
        return docker.from_env(timeout=SDK_TIMEOUT_S), docker.types.Mount

    @staticmethod
    def _check_timeout(handle: DockerLifecycleHandle) -> None:
        if handle._expired():
            raise ScanFailure("sandbox timed out")

    @staticmethod
    def reap_leftovers(client: Any) -> None:
        """Remove only old, labeled resources whose owner process is gone."""

        now = datetime.now(UTC)
        errors: list[str] = []
        for collection, kwargs in (
            (client.containers, {"all": True, "filters": {"label": "org.sentinel.managed=true"}}),
            (client.networks, {"filters": {"label": "org.sentinel.managed=true"}}),
        ):
            try:
                resources = collection.list(**kwargs)
            except Exception as exc:  # noqa: BLE001 - attempt the other collection
                errors.append(f"leftover listing failed: {exc}")
                continue
            for resource in resources:
                if _eligible(resource.attrs, now):
                    try:
                        resource.remove(force=True) if collection is client.containers else resource.remove()
                    except Exception as exc:  # noqa: BLE001 - continue with remaining resources
                        errors.append(f"leftover removal failed: {exc}")
        if errors:
            raise ScanFailure("sandbox leftovers unresolved: " + "; ".join(errors))


def _global_supervisor() -> CleanupSupervisor:
    global _SUPERVISOR
    with _SUPERVISOR_LOCK:
        if _SUPERVISOR is None:
            _SUPERVISOR = CleanupSupervisor()
            atexit.register(_shutdown_global)
        return _SUPERVISOR


def _shutdown_global() -> None:
    if _SUPERVISOR is None:
        return
    for item in _SUPERVISOR.shutdown():
        sys.stderr.write(f"Sentinel sandbox cleanup unconfirmed: {item}\n")


def _is_conflict(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    return getattr(response, "status_code", None) == 409


def _eligible(attrs: dict[str, Any], now: datetime) -> bool:
    if not isinstance(attrs, dict):
        return False
    config = attrs.get("Config") or {}
    labels = attrs.get("Labels") or (config.get("Labels") if isinstance(config, dict) else None) or {}
    raw = attrs.get("Created")
    if not isinstance(labels, dict) or not isinstance(raw, str):
        return False
    if not all(isinstance(value, str) for value in labels.values()):
        return False
    try:
        created = datetime.fromisoformat(raw)
    except ValueError:
        return False
    return created.tzinfo is not None and should_reap(labels, created, now=now)


def _check_engine(client: Any) -> None:
    try:
        version = client.version()["Version"]
        parts = tuple(int(part) for part in version.split(".")[:3])
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise ScanFailure("cannot verify Docker Engine version") from exc
    floor = tuple(int(part) for part in MINIMUM_ENGINE_VERSION.split("."))
    if parts < floor:
        raise ScanFailure(f"Docker Engine {MINIMUM_ENGINE_VERSION} or newer is required")


def _verify_network_policy(network: Any) -> None:
    """Refuse to start a container if the daemon cannot verify isolation."""
    try:
        network.reload()
        attrs = network.attrs
        options = attrs.get("Options")
        isolated = (
            attrs.get("Driver") == "bridge"
            and attrs.get("Internal") is True
            and isinstance(options, dict)
            and all(options.get(key) == value for key, value in _GATEWAY_OPTIONS.items())
        )
    except Exception as exc:
        raise ScanFailure("cannot verify Docker sandbox network isolation") from exc
    if not isolated:
        raise ScanFailure("Docker did not apply the required sandbox network isolation")


def _validate_spec(spec: ContainerSpec) -> None:
    labels = dict(spec.labels)
    if spec.image not in IMAGE_FAMILIES.values():
        raise UsageError("sandbox image is not allowlisted")
    if not spec.command or not all(isinstance(arg, str) and "\0" not in arg for arg in spec.command):
        raise UsageError("sandbox command must be nonempty exec argv")
    if not spec.network_name.startswith("sentinel-") or spec.network_name != "sentinel-" + labels.get("org.sentinel.scan_id", ""):
        raise UsageError("sandbox network name does not match scan id")
    if set(labels) != set(_LABELS) or labels["org.sentinel.managed"] != "true":
        raise UsageError("sandbox labels are invalid")
    if labels["org.sentinel.pid"] != str(os.getpid()):
        raise UsageError("sandbox pid label is invalid")
    if spec.network_internal is not True or spec.extra_hosts or spec.publish_host != "127.0.0.1":
        raise UsageError("sandbox network policy is invalid")
    if spec.gateway_mode_ipv4 != "isolated" or spec.gateway_mode_ipv6 != "isolated":
        raise UsageError("sandbox gateway modes must be isolated")
    if len(spec.mounts) != 1 or spec.mounts[0].target != "/workspace" or spec.mounts[0].read_only is not True:
        raise UsageError("sandbox requires one read-only workspace mount")
    source = Path(spec.mounts[0].source)
    if not source.is_absolute() or not source.is_dir() or checked_root(source) != source:
        raise UsageError("sandbox mount source is invalid")
    if spec.working_dir != "/workspace":
        raise UsageError("sandbox working directory is invalid")
    if spec.user != "65534:65534" or spec.read_only is not True or spec.privileged is not False:
        raise UsageError("sandbox user or filesystem policy is invalid")
    if spec.cap_drop != ("ALL",) or spec.cap_add or spec.security_opt != ("no-new-privileges:true",):
        raise UsageError("sandbox capability policy is invalid")
    if spec.mem_limit != resolve_mem_limit(spec.mem_limit) or spec.memswap_limit != spec.mem_limit:
        raise UsageError("sandbox memory policy is invalid")
    resolve_nano_cpus(spec.nano_cpus)
    resolve_pids_limit(spec.pids_limit)
    if not isinstance(spec.tmpfs, str) or not spec.tmpfs.startswith("rw,nosuid,nodev,noexec,size="):
        raise UsageError("sandbox tmpfs policy is invalid")
    size = spec.tmpfs.removeprefix("rw,nosuid,nodev,noexec,size=")
    if spec.tmpfs != tmpfs_options(resolve_tmpfs_size(size)):
        raise UsageError("sandbox tmpfs policy is invalid")
    resolve_timeout_s(spec.timeout_s)
