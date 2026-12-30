# -*- coding: utf-8 -*-
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

BUILTIN_PROFILES_DIR = Path(__file__).resolve().parent / "profiles"

_HIGH_RISK_SYSCALLS: frozenset[str] = frozenset(
    {
        "bpf",
        "init_module",
        "finit_module",
        "delete_module",
        "kexec_load",
        "kexec_file_load",
        "ptrace",
        "reboot",
        "mount",
        "umount",
        "umount2",
        "pivot_root",
        "setns",
        "unshare",
        "swapon",
        "swapoff",
        "keyctl",
        "add_key",
        "request_key",
        "userfaultfd",
        "perf_event_open",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "splice",
        "vmsplice",
        "tee",
        "open_by_handle_at",
        "name_to_handle_at",
    }
)


class SeccompFallbackPolicy(StrEnum):
    STRICT = "strict"
    FALLBACK_DOCKER_DEFAULT = "fallback_docker_default"
    AUDIT_LOG = "audit_log"


class SeccompProfileError(ValueError):
    """Raised when a seccomp profile cannot be resolved or fails validation."""


@dataclass(frozen=True, slots=True)
class SeccompProfileRef:
    """Versioned reference to a seccomp profile with explicit compatibility metadata."""

    name: str
    version: str = "v1"
    image_family: str | None = None
    path: Path | None = None
    expected_sha256: str | None = None
    fallback_policy: SeccompFallbackPolicy = SeccompFallbackPolicy.STRICT
    allow_audit_mode: bool = False

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise SeccompProfileError("seccomp profile name must be non-empty.")
        if not self.version or not self.version.strip():
            raise SeccompProfileError("seccomp profile version must be non-empty.")
        if (
            self.fallback_policy is SeccompFallbackPolicy.AUDIT_LOG
            and not self.allow_audit_mode
        ):
            raise SeccompProfileError(
                "SeccompFallbackPolicy.AUDIT_LOG requires allow_audit_mode=True "
                "because SCMP_ACT_LOG does not block syscalls."
            )
        if self.expected_sha256 is not None:
            digest = self.expected_sha256.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise SeccompProfileError(
                    "expected_sha256 must be a 64-character lowercase hex digest."
                )

    @classmethod
    def docker_default(cls) -> SeccompProfileRef:
        return cls(name="docker-default", version="runtime")

    @classmethod
    def builtin(
        cls,
        name: str,
        *,
        version: str = "v1",
        image_family: str | None = None,
        fallback_policy: SeccompFallbackPolicy = SeccompFallbackPolicy.STRICT,
    ) -> SeccompProfileRef:
        return cls(
            name=name,
            version=version,
            image_family=image_family,
            fallback_policy=fallback_policy,
        )

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        name: str | None = None,
        version: str = "custom",
        image_family: str | None = None,
        expected_sha256: str | None = None,
        fallback_policy: SeccompFallbackPolicy = SeccompFallbackPolicy.STRICT,
    ) -> SeccompProfileRef:
        resolved = Path(path)
        return cls(
            name=name or resolved.stem,
            version=version,
            image_family=image_family,
            path=resolved,
            expected_sha256=expected_sha256,
            fallback_policy=fallback_policy,
        )

    @classmethod
    def audit_log(cls) -> SeccompProfileRef:
        return cls(
            name="audit-log",
            version="v1",
            fallback_policy=SeccompFallbackPolicy.AUDIT_LOG,
            allow_audit_mode=True,
        )


@dataclass(frozen=True, slots=True)
class ResolvedSeccompProfile:
    """Resolved seccomp selection ready to be injected into docker run."""

    ref: SeccompProfileRef
    security_opt_arg: str | None
    profile_path: Path | None
    sha256: str | None
    used_fallback: bool = False
    reason: str | None = None


class SeccompProfileRegistry:
    """Resolves, verifies, and validates versioned seccomp JSON profiles."""

    def __init__(self, profiles_dir: Path | None = None) -> None:
        self._profiles_dir = profiles_dir or BUILTIN_PROFILES_DIR

    @property
    def profiles_dir(self) -> Path:
        return self._profiles_dir

    def resolve(
        self,
        ref: SeccompProfileRef,
        *,
        image: str | None = None,
    ) -> ResolvedSeccompProfile:
        if ref.name == "docker-default" and ref.path is None:
            return ResolvedSeccompProfile(
                ref=ref,
                security_opt_arg=None,
                profile_path=None,
                sha256=None,
                used_fallback=False,
                reason="Using Docker daemon default seccomp profile.",
            )

        if ref.name == "audit-log" and ref.path is None:
            if not ref.allow_audit_mode:
                raise SeccompProfileError(
                    "audit-log profile requires allow_audit_mode=True."
                )
            audit_path = self._profiles_dir / "audit-log.v1.json"
            return self._load_and_verify(ref, audit_path, allow_log_action=True)

        candidate_path = (
            ref.path
            if ref.path is not None
            else self._profiles_dir / f"{ref.name}.{ref.version}.json"
        )

        if (
            ref.image_family is not None
            and image is not None
            and not _image_matches_family(image, ref.image_family)
        ):
            mismatch = (
                f"Image '{image}' does not match seccomp profile family "
                f"'{ref.image_family}' ({ref.name}@{ref.version})."
            )
            return self._handle_resolution_failure(ref, mismatch)

        if not candidate_path.is_file():
            missing = (
                f"Seccomp profile '{ref.name}@{ref.version}' not found at "
                f"'{candidate_path}'."
            )
            return self._handle_resolution_failure(ref, missing)

        try:
            return self._load_and_verify(
                ref,
                candidate_path,
                allow_log_action=ref.allow_audit_mode,
            )
        except SeccompProfileError as exc:
            return self._handle_resolution_failure(ref, str(exc))

    def _handle_resolution_failure(
        self,
        ref: SeccompProfileRef,
        reason: str,
    ) -> ResolvedSeccompProfile:
        if ref.fallback_policy is SeccompFallbackPolicy.STRICT:
            raise SeccompProfileError(reason)

        if ref.fallback_policy is SeccompFallbackPolicy.FALLBACK_DOCKER_DEFAULT:
            logger.warning(
                "Seccomp profile '%s@%s' unavailable (%s); falling back to "
                "Docker default seccomp profile.",
                ref.name,
                ref.version,
                reason,
            )
            return ResolvedSeccompProfile(
                ref=ref,
                security_opt_arg=None,
                profile_path=None,
                sha256=None,
                used_fallback=True,
                reason=reason,
            )

        if ref.fallback_policy is SeccompFallbackPolicy.AUDIT_LOG:
            audit_path = self._profiles_dir / "audit-log.v1.json"
            if not audit_path.is_file():
                raise SeccompProfileError(
                    f"{reason} Additionally, audit-log profile was not found at '{audit_path}'."
                )
            resolved = self._load_and_verify(ref, audit_path, allow_log_action=True)
            logger.warning(
                "Seccomp profile '%s@%s' unavailable (%s); falling back to "
                "SCMP_ACT_LOG audit profile.",
                ref.name,
                ref.version,
                reason,
            )
            return ResolvedSeccompProfile(
                ref=ref,
                security_opt_arg=resolved.security_opt_arg,
                profile_path=resolved.profile_path,
                sha256=resolved.sha256,
                used_fallback=True,
                reason=reason,
            )

        raise SeccompProfileError(reason)

    def _load_and_verify(
        self,
        ref: SeccompProfileRef,
        profile_path: Path,
        *,
        allow_log_action: bool,
    ) -> ResolvedSeccompProfile:
        raw_bytes = profile_path.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()

        if ref.expected_sha256 is not None and digest != ref.expected_sha256.lower():
            raise SeccompProfileError(
                f"SHA-256 mismatch for seccomp profile '{profile_path}': "
                f"expected {ref.expected_sha256.lower()}, got {digest}."
            )

        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SeccompProfileError(
                f"Seccomp profile '{profile_path}' is not valid UTF-8 JSON: {exc}"
            ) from exc

        validate_seccomp_payload(payload, allow_log_action=allow_log_action)

        resolved_path = profile_path.resolve()
        return ResolvedSeccompProfile(
            ref=ref,
            security_opt_arg=f"seccomp={resolved_path}",
            profile_path=resolved_path,
            sha256=digest,
            used_fallback=False,
        )


def validate_seccomp_payload(
    payload: Any,
    *,
    allow_log_action: bool = False,
) -> None:
    """Validate structural safety invariants of a seccomp profile JSON document."""
    if not isinstance(payload, dict):
        raise SeccompProfileError("Seccomp profile JSON root must be an object.")

    default_action = payload.get("defaultAction")
    allowed_defaults = {"SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS"}
    if allow_log_action:
        allowed_defaults.add("SCMP_ACT_LOG")

    if default_action not in allowed_defaults:
        raise SeccompProfileError(
            f"Unsupported seccomp defaultAction '{default_action}'. "
            f"Allowed: {sorted(allowed_defaults)}."
        )

    syscalls = payload.get("syscalls")
    if not isinstance(syscalls, list):
        raise SeccompProfileError("Seccomp profile must define a 'syscalls' list.")

    for rule in syscalls:
        if not isinstance(rule, dict):
            raise SeccompProfileError("Each seccomp rule must be an object.")
        if rule.get("action") == "SCMP_ACT_ALLOW":
            names = rule.get("names", [])
            if not isinstance(names, list):
                raise SeccompProfileError("Seccomp rule 'names' must be a list.")
            forbidden = sorted(_HIGH_RISK_SYSCALLS.intersection(names))
            if forbidden:
                raise SeccompProfileError(
                    f"Seccomp profile allows forbidden high-risk syscalls: {forbidden}"
                )


def _image_matches_family(image: str, family: str) -> bool:
    normalized_image = image.strip().lower()
    normalized_family = family.strip().lower()
    return normalized_family in normalized_image
