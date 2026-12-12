"""Explicit authorization boundary for BugCrusher active reconnaissance."""
import ipaddress
import os
import re
from typing import Iterable


ACKNOWLEDGEMENT = "I_HAVE_WRITTEN_AUTHORIZATION"


def normalize_domain(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Target must be a non-empty DNS hostname.")
    raw = value.strip()
    if "://" in raw or any(char in raw for char in "/?#@:*"):
        raise ValueError("Provide a hostname only; URLs, ports, paths and wildcards are not accepted.")
    host = raw.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not accepted by the domain scope guard.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Target is not a valid IDNA hostname.") from exc
    if len(host) > 253 or not host:
        raise ValueError("Target hostname is invalid.")
    labels = host.split(".")
    if len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("Target must be a valid fully-qualified DNS hostname.")
    return host


def load_authorized_scope(environ=None) -> frozenset[str]:
    env = os.environ if environ is None else environ
    if env.get("BUGCRUSHER_SCOPE_ACK") != ACKNOWLEDGEMENT:
        return frozenset()
    raw = env.get("BUGCRUSHER_AUTHORIZED_SCOPE", "")
    domains = set()
    for entry in raw.split(","):
        entry = entry.strip()
        if entry:
            domains.add(normalize_domain(entry))
    return frozenset(domains)


def is_authorized_target(target: str, allowed_domains: Iterable[str]) -> bool:
    try:
        host = normalize_domain(target)
        allowed = {normalize_domain(domain) for domain in allowed_domains}
    except ValueError:
        return False
    return any(host == domain or host.endswith("." + domain) for domain in allowed)


def require_authorized_target(target: str, environ=None) -> str:
    allowed = load_authorized_scope(environ)
    if not allowed:
        raise PermissionError(
            "Active reconnaissance is disabled. Set BUGCRUSHER_AUTHORIZED_SCOPE "
            "to domains covered by written authorization and set BUGCRUSHER_SCOPE_ACK "
            f"to {ACKNOWLEDGEMENT}."
        )
    normalized = normalize_domain(target)
    if not is_authorized_target(normalized, allowed):
        raise PermissionError(f"Target {normalized} is outside the configured authorized scope.")
    return normalized
