"""Docker lifecycle only. No published ports or HTTP session are created here."""

from __future__ import annotations

import re
import threading
import time
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Any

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
    """Own one container and network until explicit stop or the watchdog deadline."""

    def __init__(self, scan_id: str, deadline: float) -> None:
        self.scan_id = scan_id
        self._deadline = deadline
        self._lock = threading.RLock()
        self._finished = threading.Event()
        self._container: Any | None = None
        self._network: Any | None = None
        self._timed_out = False
        self.cleanup_errors: tuple[str, ...] = ()
        self._thread = threading.Thread(target=self._watchdog, name=f"sentinel-{scan_id}", daemon=True)
        self._thread.start()

    @property
    def timed_out(self) -> bool:
        with self._lock:
            return self._timed_out

    def _attach_network(self, network: Any) -> None:
        with self._lock:
            self._network = network
            if self._timed_out:
                self._cleanup_locked()

    def _attach_container(self, container: Any) -> None:
        with self._lock:
            self._container = container
            if self._timed_out:
                self._cleanup_locked()

    def _expired(self) -> bool:
        with self._lock:
            if time.monotonic() >= self._deadline:
                self._timed_out = True
            return self._timed_out

    def _watchdog(self) -> None:
        if self._finished.wait(max(0.0, self._deadline - time.monotonic())):
            return
        with self._lock:
            self._timed_out = True
            self._cleanup_locked()

    def stop(self) -> None:
        with self._lock:
            self._cleanup_locked()
            errors = self.cleanup_errors
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=1)
        if errors:
            raise ScanFailure("sandbox cleanup failed: " + "; ".join(errors))

    def _cleanup_locked(self) -> None:
        errors: list[str] = []
        if self._container is not None:
            try:
                self._container.reload()
                if self._container.status == "running":
                    self._container.kill()
            except Exception:  # noqa: BLE001 - daemon failures must not block network cleanup
                errors.append("container kill failed")
            try:
                self._container.remove(force=True)
            except Exception:  # noqa: BLE001 - retry retained resources on the next stop
                errors.append("container removal failed")
            else:
                self._container = None
        if self._network is not None:
            try:
                self._network.remove()
            except Exception:  # noqa: BLE001 - retry retained resources on the next stop
                errors.append("network removal failed")
            else:
                self._network = None
        self.cleanup_errors = tuple(errors)
        if self._container is None and self._network is None:
            self._finished.set()


class DockerRunner:
    """Start a locally available pinned image on one isolated per-scan bridge."""

    def __init__(self, client: Any | None = None, mount_factory: Callable[..., Any] | None = None):
        self._client = client
        self._mount_factory = mount_factory

    def build_spec(self, ctx: ScanContext, plan: StartPlan) -> ContainerSpec:
        if ctx.target is None:
            raise UsageError("sandbox requires a local target")
        return build_spec(ctx, plan, root=ctx.target)

    def run(self, spec: ContainerSpec) -> SandboxHandle:
        _validate_spec(spec)
        key = next(key for key, family in IMAGE_FAMILIES.items() if family == spec.image)
        image = image_references()[key]
        labels = dict(spec.labels)
        handle = DockerLifecycleHandle(labels["org.sentinel.scan_id"], time.monotonic() + spec.timeout_s)
        try:
            client, mount_factory = self._get_client_and_mount(spec.timeout_s)
            _check_engine(client)
            self._check_timeout(handle)
            self.reap_leftovers(client)
            self._check_timeout(handle)
            try:
                client.images.get(image)
            except Exception as exc:
                raise ScanFailure("base image not present locally; Sentinel does not pull during a scan") from exc
            self._check_timeout(handle)
            network = client.networks.create(
                spec.network_name,
                driver="bridge",
                internal=True,
                labels=labels,
                options=dict(_GATEWAY_OPTIONS),
                check_duplicate=True,
            )
            handle._attach_network(network)
            self._check_timeout(handle)
            mount = spec.mounts[0]
            container = client.containers.create(
                image,
                command=list(spec.command),
                network=spec.network_name,
                mounts=[mount_factory(target=mount.target, source=mount.source, type="bind", read_only=True)],
                environment=dict(spec.env),
                labels=labels,
                user=spec.user,
                working_dir=spec.working_dir,
                read_only=True,
                cap_drop=list(spec.cap_drop),
                cap_add=[],
                security_opt=list(spec.security_opt),
                privileged=False,
                mem_limit=spec.mem_limit,
                memswap_limit=spec.memswap_limit,
                nano_cpus=spec.nano_cpus,
                pids_limit=spec.pids_limit,
                tmpfs={"/tmp": spec.tmpfs},
                detach=True,
                auto_remove=False,
            )
            handle._attach_container(container)
            self._check_timeout(handle)
            container.start()
            self._check_timeout(handle)
            return handle
        except Exception as exc:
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
        return docker.from_env(timeout=min(timeout_s, 30)), docker.types.Mount

    @staticmethod
    def _check_timeout(handle: DockerLifecycleHandle) -> None:
        if handle._expired():
            raise ScanFailure("sandbox timed out")

    @staticmethod
    def reap_leftovers(client: Any) -> None:
        """Remove only old, labeled resources whose owner process is gone."""

        now = datetime.now(UTC)
        for container in client.containers.list(all=True, filters={"label": "org.sentinel.managed=true"}):
            if _eligible(container.attrs, now):
                container.remove(force=True)
        for network in client.networks.list(filters={"label": "org.sentinel.managed=true"}):
            if _eligible(network.attrs, now):
                network.remove()


def _eligible(attrs: dict[str, Any], now: datetime) -> bool:
    labels = attrs.get("Labels") or attrs.get("Config", {}).get("Labels") or {}
    raw = attrs.get("Created")
    if not isinstance(labels, dict) or not isinstance(raw, str):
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
    if not labels["org.sentinel.pid"].isdigit():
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
