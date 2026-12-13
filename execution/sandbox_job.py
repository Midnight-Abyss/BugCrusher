"""Deny-by-default manifest for optional isolated tool execution.

This creates a reviewable job description only. It does not launch a sandbox,
grant credentials or authorize a target by itself.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass


_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_PROVIDERS = {"local", "lambda-microvm", "modal-sandbox"}


@dataclass(frozen=True)
class SandboxJob:
    provider: str
    tool: str
    scope_digest: str
    authorization_ref: str
    command: tuple[str, ...]
    timeout_seconds: int
    network_egress: tuple[str, ...]
    credentials: str = "none"


def create_sandbox_job(
    *, provider: str, tool: str, authorized_scope: str,
    authorization_ref: str, command: list[str] | tuple[str, ...],
    timeout_seconds: int = 300, network_egress: list[str] | tuple[str, ...] = (),
    authorization_confirmed: bool = False,
) -> dict:
    if provider not in _PROVIDERS:
        raise ValueError("Unsupported sandbox provider")
    if authorization_confirmed is not True:
        raise PermissionError("Explicit authorization confirmation is required")
    if not isinstance(authorized_scope, str) or not authorized_scope.strip():
        raise ValueError("An exact authorized scope is required")
    if not isinstance(authorization_ref, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", authorization_ref):
        raise ValueError("A bounded authorization reference is required")
    if not isinstance(tool, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", tool):
        raise ValueError("A valid tool identifier is required")
    if not isinstance(command, (list, tuple)) or not command or any(
        not isinstance(part, str) or not part or len(part) > 256 for part in command
    ):
        raise ValueError("Command must be a non-empty argument vector")
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 900:
        raise ValueError("Sandbox timeout must be between 1 and 900 seconds")
    if not isinstance(network_egress, (list, tuple)) or any(
        not isinstance(item, str) or not item or len(item) > 253 for item in network_egress
    ):
        raise ValueError("Network egress must be an explicit hostname allowlist")
    job = SandboxJob(
        provider=provider,
        tool=tool,
        scope_digest=hashlib.sha256(authorized_scope.strip().encode("utf-8")).hexdigest(),
        authorization_ref=authorization_ref,
        command=tuple(command),
        timeout_seconds=timeout_seconds,
        network_egress=tuple(network_egress),
    )
    return asdict(job) | {
        "command": list(job.command),
        "network_egress": list(job.network_egress),
    }
