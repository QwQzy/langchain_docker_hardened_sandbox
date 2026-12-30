# -*- coding: utf-8 -*-
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

from langchain.agents.middleware.shell_tool import DockerExecutionPolicy

from hardened_docker_sandbox.seccomp import SeccompProfileRegistry
from hardened_docker_sandbox.spec import HardenedContainerSpec, VolumeMount, _parse_bytes


@dataclass
class HardenedDockerExecutionPolicy(DockerExecutionPolicy):
    """Secure-by-default DockerExecutionPolicy backed by HardenedContainerSpec.

    ``HardenedContainerSpec`` is the single source of truth for container image,
    network, resource limits, rootfs mode, and user identity. The overlapping
    fields inherited from ``DockerExecutionPolicy`` are populated from ``spec``
    with ``init=False`` so callers cannot silently pass conflicting values.
    """

    spec: HardenedContainerSpec = field(default_factory=HardenedContainerSpec)
    seccomp_registry: SeccompProfileRegistry = field(
        default_factory=SeccompProfileRegistry
    )
    mount_host_workspace: bool = False

    image: str = field(init=False)
    network_enabled: bool = field(init=False)
    memory_bytes: int | None = field(init=False)
    cpus: str | None = field(init=False)
    read_only_rootfs: bool = field(init=False)
    user: str | None = field(init=False)

    def __post_init__(self) -> None:
        self.image = self.spec.image
        self.network_enabled = self.spec.network.mode.value != "none"
        self.memory_bytes = _parse_bytes(self.spec.memory)
        self.cpus = self.spec.cpus
        self.read_only_rootfs = self.spec.read_only_rootfs
        self.user = self.spec.user
        super().__post_init__()

    def _build_command(
        self,
        workspace: Path,
        env: Mapping[str, str],
        command: Sequence[str],
    ) -> list[str]:
        binary = self._resolve_binary()
        container_name = f"hardened-policy-{uuid.uuid4().hex[:12]}"
        effective_spec = self.spec

        if self.mount_host_workspace and self._should_mount_workspace(workspace):
            if not self.spec.allow_host_bind_mounts:
                raise ValueError(
                    "mount_host_workspace=True requires spec.allow_host_bind_mounts=True."
                )
            host_path = str(workspace)
            effective_spec = self.spec.with_updates(
                volumes=(
                    *self.spec.volumes,
                    VolumeMount(source=host_path, target=self.spec.workdir, read_only=False),
                )
            )

        argv, _ = effective_spec.build_run_args(
            container_name=container_name,
            docker_binary=binary,
            seccomp_registry=self.seccomp_registry,
            detach=False,
            remove_on_exit=self.remove_container_on_exit,
            interactive=True,
            command_override=tuple(command),
            extra_env=env,
        )

        if self.extra_run_args:
            image_index = argv.index(effective_spec.image)
            argv = [*argv[:image_index], *self.extra_run_args, *argv[image_index:]]

        return argv
