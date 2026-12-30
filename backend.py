# -*- coding: utf-8 -*-
from __future__ import annotations

import logging
import posixpath
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from typing import Protocol

from deepagents.backends.protocol import (
    FILE_NOT_FOUND,
    INVALID_PATH,
    IS_DIRECTORY,
    PERMISSION_DENIED,
    ExecuteResponse,
    FileDownloadResponse,
    FileUploadResponse,
)
from deepagents.backends.sandbox import MAX_OUTPUT_BYTES, BaseSandbox

from hardened_docker_sandbox.seccomp import ResolvedSeccompProfile, SeccompProfileRegistry
from hardened_docker_sandbox.spec import HardenedContainerSpec

logger = logging.getLogger(__name__)

_TRUNCATION_MARKER = "\n... [output truncated] ...\n"

_CONTAINER_STREAM_WRITE_SCRIPT = """
target=$1
parent=$(dirname "$target")
if [ -d "$target" ]; then
    printf 'EISDIR\\n' >&2
    exit 21
fi
err=$(mkdir -p "$parent" 2>&1)
rc=$?
if [ $rc -ne 0 ]; then
    case "$err" in
        *"Read-only file system"*) printf 'EROFS\\n' >&2; exit 30 ;;
        *"Permission denied"*) printf 'EACCES\\n' >&2; exit 13 ;;
        *) printf 'OSERROR:%s\\n' "$err" >&2; exit 1 ;;
    esac
fi
err=$( { cat > "$target"; } 2>&1 )
rc=$?
if [ $rc -ne 0 ]; then
    case "$err" in
        *"Read-only file system"*) printf 'EROFS\\n' >&2; exit 30 ;;
        *"Permission denied"*) printf 'EACCES\\n' >&2; exit 13 ;;
        *"Is a directory"*) printf 'EISDIR\\n' >&2; exit 21 ;;
        *) printf 'OSERROR:%s\\n' "$err" >&2; exit 1 ;;
    esac
fi
""".strip()

_CONTAINER_STREAM_READ_SCRIPT = """
target=$1
if [ -d "$target" ]; then
    printf 'EISDIR\\n' >&2
    exit 21
fi
if [ ! -e "$target" ]; then
    printf 'ENOENT\\n' >&2
    exit 2
fi
if [ ! -r "$target" ]; then
    printf 'EACCES\\n' >&2
    exit 13
fi
exec cat "$target"
""".strip()


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Low-level subprocess result returned by a CommandRunner."""

    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False


class CommandRunner(Protocol):
    """Abstraction over executing host docker CLI invocations."""

    def run(
        self,
        argv: list[str],
        *,
        stdin_bytes: bytes | None = None,
        timeout: int | None = None,
    ) -> CommandResult:
        ...


class SubprocessCommandRunner:
    """Default CommandRunner backed by subprocess.run."""

    def run(
        self,
        argv: list[str],
        *,
        stdin_bytes: bytes | None = None,
        timeout: int | None = None,
    ) -> CommandResult:
        effective_timeout = None if timeout in (None, 0) else timeout
        stdin_kwargs: dict[str, object] = (
            {"input": stdin_bytes}
            if stdin_bytes is not None
            else {"stdin": subprocess.DEVNULL}
        )
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                timeout=effective_timeout,
                check=False,
                **stdin_kwargs,
            )
            return CommandResult(
                returncode=completed.returncode,
                stdout=completed.stdout or b"",
                stderr=completed.stderr or b"",
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout_raw = exc.stdout if isinstance(exc.stdout, bytes) else (
                exc.stdout.encode("utf-8", errors="replace") if exc.stdout else b""
            )
            stderr_raw = exc.stderr if isinstance(exc.stderr, bytes) else (
                exc.stderr.encode("utf-8", errors="replace") if exc.stderr else b""
            )
            return CommandResult(
                returncode=None,
                stdout=stdout_raw,
                stderr=stderr_raw,
                timed_out=True,
            )


class HardenedDockerSandbox(BaseSandbox):
    """LangChain / DeepAgents SandboxBackendProtocol implementation backed by hardened Docker.

    Inherits BaseSandbox so ls, read, write, edit, grep, glob, and delete
    automatically delegate to execute() and upload_files(). File transfers
    stream over POSIX sh via docker exec rather than docker cp or host -v
    bind mounts, so upload_files()/download_files() do not require python3 in
    the container image.
    """

    enable_capture_offload = False

    def __init__(
        self,
        spec: HardenedContainerSpec | None = None,
        *,
        container_name: str | None = None,
        docker_binary: str = "docker",
        shell: str = "/bin/sh",
        runner: CommandRunner | None = None,
        seccomp_registry: SeccompProfileRegistry | None = None,
        max_output_bytes: int = MAX_OUTPUT_BYTES,
        auto_start: bool = True,
    ) -> None:
        self._spec = spec or HardenedContainerSpec()
        self._container_name = container_name or f"hardened-sandbox-{uuid.uuid4().hex[:12]}"
        self._docker_binary = docker_binary
        self._shell = shell
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._seccomp_registry = seccomp_registry or SeccompProfileRegistry()
        self._max_output_bytes = max_output_bytes
        self._started = False
        self._closed = False
        self._needs_recreation = False
        self._last_used_monotonic = time.monotonic()
        self._resolved_seccomp: ResolvedSeccompProfile | None = None
        self._run_argv: list[str] | None = None

        if auto_start:
            self.start()

    @property
    def id(self) -> str:
        return self._container_name

    @property
    def spec(self) -> HardenedContainerSpec:
        return self._spec

    @property
    def resolved_seccomp(self) -> ResolvedSeccompProfile | None:
        return self._resolved_seccomp

    @property
    def is_started(self) -> bool:
        return self._started and not self._closed

    @property
    def needs_recreation(self) -> bool:
        return self._needs_recreation

    def __enter__(self) -> HardenedDockerSandbox:
        if not self._started:
            self.start()
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    def start(self) -> None:
        """Start the hardened container using the immutable HardenedContainerSpec."""
        if self._closed:
            raise RuntimeError(f"Sandbox '{self._container_name}' is already closed.")
        if self._started:
            return

        docker_bin = self._resolve_docker_binary()
        argv, resolved = self._spec.build_run_args(
            container_name=self._container_name,
            docker_binary=docker_bin,
            seccomp_registry=self._seccomp_registry,
            detach=True,
            remove_on_exit=False,
        )
        result = self._runner.run(argv, timeout=60)
        if result.timed_out or result.returncode != 0:
            err_text = _decode_bytes(result.stderr or result.stdout).strip()
            raise RuntimeError(
                f"Failed to start hardened sandbox '{self._container_name}' "
                f"(exit={result.returncode}): {err_text}"
            )

        self._run_argv = argv
        self._resolved_seccomp = resolved
        self._started = True
        self._needs_recreation = False
        self._last_used_monotonic = time.monotonic()

    def close(self) -> None:
        """Force-remove the backing container and permanently close this backend."""
        if self._closed:
            return
        self._closed = True
        self._destroy_container()

    async def aclose(self) -> None:
        self.close()

    def is_expired(self, *, now_monotonic: float | None = None) -> bool:
        """Return True when an idle_ttl_seconds budget has elapsed."""
        ttl = self._spec.idle_ttl_seconds
        if ttl is None:
            return False
        current = time.monotonic() if now_monotonic is None else now_monotonic
        return (current - self._last_used_monotonic) >= ttl

    def execute(
        self,
        command: str,
        *,
        timeout: int | None = None,
    ) -> ExecuteResponse:
        """Execute a shell command inside the hardened container via docker exec."""
        self._ensure_running()
        effective_timeout = (
            self._spec.default_timeout_seconds if timeout is None else timeout
        )
        if effective_timeout < 0:
            raise ValueError(f"timeout must be non-negative, got {effective_timeout}.")

        docker_bin = self._resolve_docker_binary()
        exec_argv = [
            docker_bin,
            "exec",
            "-u",
            self._spec.user,
            "-w",
            self._spec.workdir,
            self._container_name,
            self._shell,
            "-c",
            command,
        ]
        result = self._runner.run(exec_argv, timeout=effective_timeout)
        return self._finalize_exec_result(result, effective_timeout)

    def execute_script_stdin(
        self,
        code: str,
        *,
        interpreter: tuple[str, ...] = ("python3", "-"),
        timeout: int | None = None,
    ) -> ExecuteResponse:
        """Stream a script directly via stdin without writing code files to disk."""
        self._ensure_running()
        effective_timeout = (
            self._spec.default_timeout_seconds if timeout is None else timeout
        )
        if effective_timeout < 0:
            raise ValueError(f"timeout must be non-negative, got {effective_timeout}.")

        docker_bin = self._resolve_docker_binary()
        exec_argv = [
            docker_bin,
            "exec",
            "-i",
            "-u",
            self._spec.user,
            "-w",
            self._spec.workdir,
            self._container_name,
            *interpreter,
        ]
        result = self._runner.run(
            exec_argv,
            stdin_bytes=code.encode("utf-8"),
            timeout=effective_timeout,
        )
        return self._finalize_exec_result(result, effective_timeout)

    def upload_files(
        self,
        files: list[tuple[str, bytes]],
    ) -> list[FileUploadResponse]:
        """Upload files by streaming bytes over docker exec -i sh (avoids docker cp and python3)."""
        if self._closed:
            raise RuntimeError(f"Sandbox '{self._container_name}' has been closed.")
        docker_bin = self._resolve_docker_binary()
        responses: list[FileUploadResponse] = []

        for raw_path, content in files:
            normalized = _validate_container_path(raw_path)
            if normalized is None:
                responses.append(FileUploadResponse(path=raw_path, error=INVALID_PATH))
                continue

            self._ensure_running()
            exec_argv = [
                docker_bin,
                "exec",
                "-i",
                "-u",
                self._spec.user,
                "-w",
                self._spec.workdir,
                self._container_name,
                self._shell,
                "-c",
                _CONTAINER_STREAM_WRITE_SCRIPT,
                "_",
                normalized,
            ]
            result = self._runner.run(
                exec_argv,
                stdin_bytes=content,
                timeout=self._spec.default_timeout_seconds,
            )
            if result.timed_out:
                self._handle_timeout_cleanup()
                responses.append(
                    FileUploadResponse(path=raw_path, error="upload_timed_out")
                )
            elif result.returncode == 0:
                self._last_used_monotonic = time.monotonic()
                responses.append(FileUploadResponse(path=raw_path, error=None))
            else:
                self._last_used_monotonic = time.monotonic()
                responses.append(
                    FileUploadResponse(
                        path=raw_path,
                        error=_map_transfer_error(result.returncode, result.stderr),
                    )
                )

        return responses

    def download_files(
        self,
        paths: list[str],
    ) -> list[FileDownloadResponse]:
        """Download files by streaming bytes out over docker exec sh (avoids docker cp and python3)."""
        if self._closed:
            raise RuntimeError(f"Sandbox '{self._container_name}' has been closed.")
        docker_bin = self._resolve_docker_binary()
        responses: list[FileDownloadResponse] = []

        for raw_path in paths:
            normalized = _validate_container_path(raw_path)
            if normalized is None:
                responses.append(
                    FileDownloadResponse(path=raw_path, content=None, error=INVALID_PATH)
                )
                continue

            self._ensure_running()
            exec_argv = [
                docker_bin,
                "exec",
                "-u",
                self._spec.user,
                "-w",
                self._spec.workdir,
                self._container_name,
                self._shell,
                "-c",
                _CONTAINER_STREAM_READ_SCRIPT,
                "_",
                normalized,
            ]
            result = self._runner.run(
                exec_argv,
                timeout=self._spec.default_timeout_seconds,
            )
            if result.timed_out:
                self._handle_timeout_cleanup()
                responses.append(
                    FileDownloadResponse(
                        path=raw_path,
                        content=None,
                        error="download_timed_out",
                    )
                )
            elif result.returncode == 0:
                self._last_used_monotonic = time.monotonic()
                responses.append(
                    FileDownloadResponse(
                        path=raw_path,
                        content=result.stdout,
                        error=None,
                    )
                )
            else:
                self._last_used_monotonic = time.monotonic()
                responses.append(
                    FileDownloadResponse(
                        path=raw_path,
                        content=None,
                        error=_map_transfer_error(result.returncode, result.stderr),
                    )
                )

        return responses

    def _finalize_exec_result(
        self,
        result: CommandResult,
        effective_timeout: int,
    ) -> ExecuteResponse:
        combined = _combine_output(result.stdout, result.stderr)
        if result.timed_out:
            self._handle_timeout_cleanup()
            timeout_note = f"\n[Command timed out after {effective_timeout}s; container destroyed]"
            combined = f"{combined}{timeout_note}" if combined else timeout_note.lstrip("\n")
        else:
            self._last_used_monotonic = time.monotonic()

        output, truncated = _truncate_utf8(combined, self._max_output_bytes)
        return ExecuteResponse(
            output=output,
            exit_code=result.returncode,
            truncated=truncated,
        )

    def _handle_timeout_cleanup(self) -> None:
        logger.warning(
            "Command timed out in sandbox '%s'; destroying container to terminate runaway processes.",
            self._container_name,
        )
        self._destroy_container()
        self._needs_recreation = True

    def _destroy_container(self) -> None:
        if not self._started:
            return
        self._started = False
        try:
            docker_bin = self._resolve_docker_binary()
            self._runner.run([docker_bin, "rm", "-f", self._container_name], timeout=30)
        except Exception:
            logger.exception("Failed to remove sandbox container '%s'", self._container_name)

    def _ensure_running(self) -> None:
        if self._closed:
            raise RuntimeError(f"Sandbox '{self._container_name}' has been closed.")
        if self._needs_recreation:
            self.start()
            return
        if self._started and self.is_expired():
            logger.info(
                "Sandbox '%s' exceeded idle TTL (%ss); recreating container.",
                self._container_name,
                self._spec.idle_ttl_seconds,
            )
            self._destroy_container()
            self.start()
            return
        if not self._started:
            self.start()

    def _resolve_docker_binary(self) -> str:
        if not isinstance(self._runner, SubprocessCommandRunner):
            return self._docker_binary
        resolved = shutil.which(self._docker_binary)
        if resolved is None:
            raise RuntimeError(
                f"Docker CLI '{self._docker_binary}' was not found on PATH."
            )
        return resolved


def _validate_container_path(path: str) -> str | None:
    if not path or "\x00" in path or not path.startswith("/"):
        return None
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        return None
    return normalized


def _decode_bytes(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _combine_output(stdout: bytes, stderr: bytes) -> str:
    out_text = _decode_bytes(stdout)
    err_text = _decode_bytes(stderr)
    if out_text and err_text:
        return f"{out_text}\n{err_text}" if not out_text.endswith("\n") else f"{out_text}{err_text}"
    return out_text or err_text


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False

    marker_bytes = _TRUNCATION_MARKER.encode("utf-8")
    if max_bytes <= len(marker_bytes):
        tail = encoded[-max_bytes:].decode("utf-8", errors="ignore")
        return tail, True

    remaining = max_bytes - len(marker_bytes)
    head_budget = remaining // 2
    tail_budget = remaining - head_budget
    head = encoded[:head_budget].decode("utf-8", errors="ignore")
    tail = encoded[-tail_budget:].decode("utf-8", errors="ignore") if tail_budget > 0 else ""
    return f"{head}{_TRUNCATION_MARKER}{tail}", True


def _map_transfer_error(returncode: int | None, stderr: bytes) -> str:
    marker = _decode_bytes(stderr).strip()
    if returncode == 2 or marker.startswith("ENOENT"):
        return FILE_NOT_FOUND
    if returncode == 21 or marker.startswith("EISDIR"):
        return IS_DIRECTORY
    if returncode in (13, 30) or marker.startswith(("EACCES", "EROFS")):
        return PERMISSION_DENIED
    return marker or f"transfer_failed_exit_{returncode}"
