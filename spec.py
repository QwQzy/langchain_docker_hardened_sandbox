# -*- coding: utf-8 -*-
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Mapping

from hardened_docker_sandbox.seccomp import (
    ResolvedSeccompProfile,
    SeccompFallbackPolicy,
    SeccompProfileRef,
    SeccompProfileRegistry,
)

_MEMORY_SIZE_PATTERN = re.compile(r"^\d+[bBkKmMgG]?$")
_USER_SPEC_PATTERN = re.compile(r"^(?P<uid>\d+)(:(?P<gid>\d+))?$")
_FORBIDDEN_CAPABILITIES: frozenset[str] = frozenset(
    {
        "ALL",
        "SYS_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "SYS_RAWIO",
        "DAC_OVERRIDE",
        "DAC_READ_SEARCH",
        "NET_ADMIN",
        "NET_RAW",
        "SETUID",
        "SETGID",
    }
)
_SUSPECT_CREDENTIAL_ENV_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(^|_)(API_?KEY|SECRET|ACCESS_?KEY|SECRET_?KEY|SESSION_?TOKEN|AUTH_?TOKEN|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|CREDENTIAL|CREDENTIALS|CLIENT_?SECRET|SIGNING_?KEY)($|_)",
        re.IGNORECASE,
    ),
)
_KNOWN_CREDENTIAL_ENV_NAMES: frozenset[str] = frozenset(
    {
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GCP_SERVICE_ACCOUNT_KEY",
        "AZURE_CLIENT_SECRET",
        "AZURE_STORAGE_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "LANGSMITH_API_KEY",
        "LANGCHAIN_API_KEY",
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "DATABASE_URL",
    }
)


class NetworkMode(StrEnum):
    NONE = "none"
    INTERNAL_PROXY = "internal_proxy"
    CUSTOM = "custom"


class LifecycleScope(StrEnum):
    THREAD = "thread"
    ASSISTANT = "assistant"


@dataclass(frozen=True, slots=True)
class TmpfsMount:
    """Immutable specification for a container tmpfs mount point."""

    target: str
    size: str = "64m"
    noexec: bool = True
    nosuid: bool = True
    nodev: bool = True
    mode: str | None = None

    def __post_init__(self) -> None:
        if not self.target.startswith("/"):
            raise ValueError(f"tmpfs target must be an absolute path: {self.target!r}")
        if not _MEMORY_SIZE_PATTERN.fullmatch(self.size):
            raise ValueError(f"Invalid tmpfs size: {self.size!r}")
        if not self.nosuid:
            raise ValueError("tmpfs mounts must keep nosuid=True to block setuid escalation.")
        if self.mode is not None and not re.fullmatch(r"[0-7]{3,4}", self.mode):
            raise ValueError(f"Invalid tmpfs octal mode: {self.mode!r}")

    def to_docker_arg(self) -> str:
        options = ["rw"]
        if self.noexec:
            options.append("noexec")
        if self.nosuid:
            options.append("nosuid")
        if self.nodev:
            options.append("nodev")
        options.append(f"size={self.size}")
        if self.mode is not None:
            options.append(f"mode={self.mode}")
        return f"{self.target}:{','.join(options)}"


@dataclass(frozen=True, slots=True)
class VolumeMount:
    """Explicit opt-in named volume or controlled mount."""

    source: str
    target: str
    read_only: bool = True

    def __post_init__(self) -> None:
        if not self.source or not self.source.strip():
            raise ValueError("VolumeMount source must be non-empty.")
        if not self.target.startswith("/"):
            raise ValueError(f"VolumeMount target must be absolute: {self.target!r}")
        if self.target == "/":
            raise ValueError("VolumeMount target must not overwrite '/'.")

    def to_docker_arg(self) -> str:
        mode = "ro" if self.read_only else "rw"
        return f"{self.source}:{self.target}:{mode}"


@dataclass(frozen=True, slots=True)
class NetworkConfig:
    """Default-closed container network configuration."""

    mode: NetworkMode = NetworkMode.NONE
    network_name: str | None = None
    http_proxy: str | None = None
    https_proxy: str | None = None
    no_proxy: str | None = None

    def __post_init__(self) -> None:
        if self.mode is NetworkMode.NONE:
            if self.network_name is not None:
                raise ValueError("network_name cannot be set when mode is NetworkMode.NONE.")
            if self.http_proxy or self.https_proxy:
                raise ValueError("proxy URLs require NetworkMode.INTERNAL_PROXY.")
        elif self.mode is NetworkMode.INTERNAL_PROXY:
            if not self.network_name or not self.network_name.strip():
                raise ValueError(
                    "NetworkMode.INTERNAL_PROXY requires an explicit --internal network_name."
                )
            if not (self.http_proxy or self.https_proxy):
                raise ValueError(
                    "NetworkMode.INTERNAL_PROXY requires http_proxy or https_proxy pointing to the egress proxy."
                )
        elif self.mode is NetworkMode.CUSTOM:
            if not self.network_name or not self.network_name.strip():
                raise ValueError("NetworkMode.CUSTOM requires an explicit network_name.")
            if self.network_name.strip() == "host":
                raise ValueError("--network=host is disallowed in HardenedContainerSpec.")

    @classmethod
    def isolated(cls) -> NetworkConfig:
        return cls(mode=NetworkMode.NONE)

    @classmethod
    def via_egress_proxy(
        cls,
        *,
        internal_network: str,
        proxy_url: str,
        no_proxy: str = "localhost,127.0.0.1",
    ) -> NetworkConfig:
        return cls(
            mode=NetworkMode.INTERNAL_PROXY,
            network_name=internal_network,
            http_proxy=proxy_url,
            https_proxy=proxy_url,
            no_proxy=no_proxy,
        )

    def to_docker_args(self) -> list[str]:
        if self.mode is NetworkMode.NONE:
            return ["--network", "none"]
        args = ["--network", self.network_name or "none"]
        if self.http_proxy:
            args.extend(["-e", f"HTTP_PROXY={self.http_proxy}"])
        if self.https_proxy:
            args.extend(["-e", f"HTTPS_PROXY={self.https_proxy}"])
        if self.no_proxy:
            args.extend(["-e", f"NO_PROXY={self.no_proxy}"])
        return args


@dataclass(frozen=True, slots=True)
class HardenedContainerSpec:
    """Immutable container specification enforcing secure-by-default Docker hardening.

    All hardening flags are injected by the backend at container creation time
    so security never depends on image Dockerfile settings such as USER.
    Any relaxation requires explicit opt-in fields.
    """

    image: str = "python:3.12-slim"
    workdir: str = "/workspace"
    user: str = "1000:1000"
    read_only_rootfs: bool = True
    tmpfs_mounts: tuple[TmpfsMount, ...] = field(
        default_factory=lambda: (
            TmpfsMount(target="/tmp", size="64m", noexec=True, nosuid=True, mode="1777"),
            TmpfsMount(target="/workspace", size="128m", noexec=False, nosuid=True, mode="1777"),
        )
    )
    volumes: tuple[VolumeMount, ...] = ()
    allow_host_bind_mounts: bool = False
    network: NetworkConfig = field(default_factory=NetworkConfig.isolated)
    drop_all_capabilities: bool = True
    cap_add: tuple[str, ...] = ()
    no_new_privileges: bool = True
    memory: str = "256m"
    memory_swap: str | None = None
    cpus: str = "0.5"
    pids_limit: int = 64
    seccomp: SeccompProfileRef = field(default_factory=SeccompProfileRef.docker_default)
    env: tuple[tuple[str, str], ...] = ()
    allow_sensitive_env: bool = False
    lifecycle_scope: LifecycleScope = LifecycleScope.THREAD
    idle_ttl_seconds: int | None = None
    default_timeout_seconds: int = 30
    entrypoint_command: tuple[str, ...] = ("sleep", "infinity")
    labels: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.image or not self.image.strip():
            raise ValueError("image must be a non-empty Docker image reference.")
        if not self.workdir.startswith("/"):
            raise ValueError(f"workdir must be an absolute path: {self.workdir!r}")

        user_match = _USER_SPEC_PATTERN.fullmatch(self.user.strip())
        if user_match is None:
            raise ValueError(
                f"user must be a numeric uid or uid:gid pair (e.g. '1000:1000'), got {self.user!r}."
            )
        if int(user_match.group("uid")) == 0:
            raise ValueError("Running the sandbox container as uid 0 (root) is disallowed.")

        if not self.drop_all_capabilities:
            raise ValueError("drop_all_capabilities must remain True; use cap_add for minimal opt-in.")
        if not self.no_new_privileges:
            raise ValueError("no_new_privileges must remain True to block setuid/file-cap escalation.")

        normalized_caps: list[str] = []
        for cap in self.cap_add:
            upper = cap.strip().upper().removeprefix("CAP_")
            if not upper:
                raise ValueError("cap_add entries must be non-empty.")
            if upper in _FORBIDDEN_CAPABILITIES:
                raise ValueError(f"Capability {upper!r} is disallowed in HardenedContainerSpec.")
            normalized_caps.append(upper)
        object.__setattr__(self, "cap_add", tuple(normalized_caps))

        if not _MEMORY_SIZE_PATTERN.fullmatch(self.memory):
            raise ValueError(f"Invalid memory limit: {self.memory!r}")

        effective_swap = self.memory if self.memory_swap is None else self.memory_swap
        if effective_swap == "-1":
            raise ValueError("Unbounded swap (--memory-swap=-1) is disallowed.")
        if not _MEMORY_SIZE_PATTERN.fullmatch(effective_swap):
            raise ValueError(f"Invalid memory_swap limit: {effective_swap!r}")
        if _parse_bytes(effective_swap) < _parse_bytes(self.memory):
            raise ValueError("memory_swap must be greater than or equal to memory.")
        object.__setattr__(self, "memory_swap", effective_swap)

        try:
            cpus_value = float(self.cpus)
        except ValueError as exc:
            raise ValueError(f"cpus must be a positive numeric string, got {self.cpus!r}.") from exc
        if cpus_value <= 0:
            raise ValueError(f"cpus must be positive, got {self.cpus!r}.")

        if self.pids_limit <= 0:
            raise ValueError(f"pids_limit must be positive, got {self.pids_limit!r}.")
        if self.default_timeout_seconds < 0:
            raise ValueError("default_timeout_seconds must be non-negative.")

        if self.lifecycle_scope is LifecycleScope.ASSISTANT:
            if self.idle_ttl_seconds is None or self.idle_ttl_seconds <= 0:
                raise ValueError(
                    "LifecycleScope.ASSISTANT requires a positive idle_ttl_seconds to prevent unbounded state accumulation."
                )
        elif self.idle_ttl_seconds is not None and self.idle_ttl_seconds <= 0:
            raise ValueError("idle_ttl_seconds must be positive when provided.")

        for mount in self.volumes:
            is_host_path = mount.source.startswith("/") or mount.source.startswith(".") or (
                len(mount.source) >= 2 and mount.source[1] == ":"
            )
            if is_host_path and not self.allow_host_bind_mounts:
                raise ValueError(
                    f"Host bind mount {mount.source!r} requires allow_host_bind_mounts=True."
                )

        if not self.allow_sensitive_env:
            for key, _ in self.env:
                if _looks_like_credential_env(key):
                    raise ValueError(
                        f"Environment variable {key!r} looks like a credential. "
                        "Keep real credentials outside the sandbox (inject via egress proxy), "
                        "or pass allow_sensitive_env=True explicitly for surrogate/dummy values."
                    )

        if not self.entrypoint_command:
            raise ValueError("entrypoint_command must be non-empty.")

    @classmethod
    def for_code_judge(
        cls,
        *,
        image: str = "python:3.11-slim",
        seccomp: SeccompProfileRef | None = None,
        memory: str = "256m",
        cpus: str = "0.5",
        pids_limit: int = 64,
        default_timeout_seconds: int = 10,
    ) -> HardenedContainerSpec:
        """Level-1 preset for stateless compute-only code execution (OJ / judge)."""
        return cls(
            image=image,
            workdir="/tmp",
            tmpfs_mounts=(
                TmpfsMount(target="/tmp", size="64m", noexec=True, nosuid=True, mode="1777"),
            ),
            network=NetworkConfig.isolated(),
            memory=memory,
            memory_swap=memory,
            cpus=cpus,
            pids_limit=pids_limit,
            seccomp=seccomp
            or SeccompProfileRef.builtin(
                "python-code-exec",
                version="v1",
                image_family="python",
                fallback_policy=SeccompFallbackPolicy.FALLBACK_DOCKER_DEFAULT,
            ),
            lifecycle_scope=LifecycleScope.THREAD,
            default_timeout_seconds=default_timeout_seconds,
        )

    @classmethod
    def for_coding_agent(
        cls,
        *,
        image: str = "python:3.12-slim",
        network: NetworkConfig | None = None,
        workspace_size: str = "200m",
        tmp_size: str = "100m",
        memory: str = "512m",
        cpus: str = "1.0",
        pids_limit: int = 128,
        seccomp: SeccompProfileRef | None = None,
        lifecycle_scope: LifecycleScope = LifecycleScope.THREAD,
        idle_ttl_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
        allow_sensitive_env: bool = False,
        default_timeout_seconds: int = 60,
    ) -> HardenedContainerSpec:
        """Level-2 preset for stateful coding agents with a bounded tmpfs workspace."""
        return cls(
            image=image,
            workdir="/workspace",
            tmpfs_mounts=(
                TmpfsMount(target="/tmp", size=tmp_size, noexec=False, nosuid=True, mode="1777"),
                TmpfsMount(
                    target="/workspace",
                    size=workspace_size,
                    noexec=False,
                    nosuid=True,
                    mode="1777",
                ),
            ),
            network=network or NetworkConfig.isolated(),
            memory=memory,
            memory_swap=memory,
            cpus=cpus,
            pids_limit=pids_limit,
            seccomp=seccomp or SeccompProfileRef.docker_default(),
            lifecycle_scope=lifecycle_scope,
            idle_ttl_seconds=idle_ttl_seconds,
            env=tuple((env or {}).items()),
            allow_sensitive_env=allow_sensitive_env,
            default_timeout_seconds=default_timeout_seconds,
        )

    def with_updates(self, **changes: object) -> HardenedContainerSpec:
        """Return a new validated copy with explicit overrides."""
        return replace(self, **changes)

    def build_run_args(
        self,
        *,
        container_name: str,
        docker_binary: str = "docker",
        seccomp_registry: SeccompProfileRegistry | None = None,
        detach: bool = True,
        remove_on_exit: bool = False,
        interactive: bool = False,
        command_override: tuple[str, ...] | None = None,
        extra_env: Mapping[str, str] | None = None,
    ) -> tuple[list[str], ResolvedSeccompProfile]:
        """Compile the immutable spec into deterministic docker run argv."""
        registry = seccomp_registry or SeccompProfileRegistry()
        resolved_seccomp = registry.resolve(self.seccomp, image=self.image)

        argv: list[str] = [docker_binary, "run"]
        if detach:
            argv.append("-d")
        if interactive:
            argv.append("-i")
        if remove_on_exit:
            argv.append("--rm")

        argv.extend(["--name", container_name])
        argv.extend(self.network.to_docker_args())

        if self.read_only_rootfs:
            argv.append("--read-only")

        for mount in self.tmpfs_mounts:
            argv.extend(["--tmpfs", mount.to_docker_arg()])

        for volume in self.volumes:
            argv.extend(["-v", volume.to_docker_arg()])

        if self.drop_all_capabilities:
            argv.extend(["--cap-drop", "ALL"])
        for cap in self.cap_add:
            argv.extend(["--cap-add", cap])

        argv.extend(["--user", self.user])

        if self.no_new_privileges:
            argv.extend(["--security-opt", "no-new-privileges:true"])

        if resolved_seccomp.security_opt_arg is not None:
            argv.extend(["--security-opt", resolved_seccomp.security_opt_arg])

        argv.extend(["--memory", self.memory])
        argv.extend(["--memory-swap", self.memory_swap or self.memory])
        argv.extend(["--cpus", self.cpus])
        argv.extend(["--pids-limit", str(self.pids_limit)])
        argv.extend(["-w", self.workdir])

        merged_env = dict(self.env)
        if extra_env:
            for key, value in extra_env.items():
                if not self.allow_sensitive_env and _looks_like_credential_env(key):
                    raise ValueError(
                        f"Environment variable {key!r} looks like a credential and is blocked."
                    )
                merged_env[key] = value

        for key, value in merged_env.items():
            argv.extend(["-e", f"{key}={value}"])

        all_labels = {
            "hardened-docker-sandbox.managed": "true",
            "hardened-docker-sandbox.scope": self.lifecycle_scope.value,
            "hardened-docker-sandbox.seccomp": f"{self.seccomp.name}@{self.seccomp.version}",
        }
        all_labels.update(dict(self.labels))
        for key, value in all_labels.items():
            argv.extend(["--label", f"{key}={value}"])

        argv.append(self.image)
        argv.extend(command_override if command_override is not None else self.entrypoint_command)
        return argv, resolved_seccomp


def _parse_bytes(size: str) -> int:
    suffix = size[-1].lower()
    multipliers = {"b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}
    if suffix in multipliers:
        return int(size[:-1]) * multipliers[suffix]
    return int(size)


def _looks_like_credential_env(key: str) -> bool:
    normalized = key.strip().upper()
    if normalized in _KNOWN_CREDENTIAL_ENV_NAMES:
        return True
    return any(pattern.search(normalized) for pattern in _SUSPECT_CREDENTIAL_ENV_PATTERNS)
