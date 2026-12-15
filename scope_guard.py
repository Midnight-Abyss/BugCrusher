"""Explicit authorization boundary for BugCrusher active reconnaissance."""
import ipaddress
import os
import re
from typing import Iterable
from urllib.parse import urlsplit, urlunsplit


ACKNOWLEDGEMENT = "I_HAVE_WRITTEN_AUTHORIZATION"
NETWORK_ACKNOWLEDGEMENT = "I_HAVE_WRITTEN_AUTHORIZATION_FOR_NETWORKS"
INTRUSIVE_ACKNOWLEDGEMENT = "I_HAVE_APPROVED_INTRUSIVE_TESTS"
BROWSER_ACKNOWLEDGEMENT = "I_HAVE_APPROVED_BROWSER_CREDENTIAL_TESTS"
PHYSICAL_ACKNOWLEDGEMENT = "I_HAVE_APPROVED_PHYSICAL_TESTS"


def normalize_domain(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Target must be a non-empty DNS hostname.")
    raw = value.strip()
    if "://" in raw or any(char in raw for char in "/?#@:*"):
        raise ValueError("Provide a hostname only; URLs, ports, paths and wildcards are not accepted.")
    if raw.endswith(".."):
        raise ValueError("Target hostname may contain at most one trailing root dot.")
    host = (raw[:-1] if raw.endswith(".") else raw).lower()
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


def require_execution_enabled(environ=None) -> None:
    """Raise before any guarded action when the operator kill switch is active.

    Set BUGCRUSHER_KILL_SWITCH=true for immediate process-level shutdown, or
    configure BUGCRUSHER_KILL_SWITCH_FILE in each worker/service environment
    and create that marker file to stop all workers sharing the configured path.
    """
    env = os.environ if environ is None else environ
    if env.get("BUGCRUSHER_KILL_SWITCH", "").strip().lower() in {"1", "true", "yes", "on", "enabled"}:
        raise PermissionError("BugCrusher execution is halted by the operator kill switch.")
    marker = env.get("BUGCRUSHER_KILL_SWITCH_FILE", "").strip()
    if marker:
        try:
            os.lstat(marker)
        except FileNotFoundError:
            # Only a confirmed missing marker means execution may continue.
            pass
        except OSError as exc:
            # Permission and filesystem errors must never disable the stop control.
            raise PermissionError(
                "BugCrusher kill-switch state could not be verified; execution is halted."
            ) from exc
        else:
            raise PermissionError("BugCrusher execution is halted by the operator kill-switch marker.")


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
    require_execution_enabled(environ)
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


def require_authorized_url(value: str, environ=None) -> str:
    """Validate an absolute HTTP(S) URL against the authorized DNS domain list."""
    require_execution_enabled(environ)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Target URL must be a non-empty absolute HTTP(S) URL.")
    # urllib.parse.urlsplit strips some ASCII controls and treats backslashes
    # differently from browser URL parsers. Reject these ambiguous inputs
    # before parsing so the authorization check and eventual client cannot
    # silently operate on different canonical URLs.
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in value) or "\\" in value:
        raise ValueError("Target URL must not contain control characters, whitespace or backslashes.")
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target URL is malformed.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only absolute HTTP(S) URLs are accepted.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or parsed.fragment:
        raise ValueError("URL credentials and fragments are not accepted.")
    if parsed.netloc.endswith(":"):
        raise ValueError("URL authority must not contain an empty port delimiter.")
    expected_port = 443 if parsed.scheme.lower() == "https" else 80
    if port is not None and port != expected_port:
        raise ValueError("Non-standard URL ports require a separate reviewed scope policy.")
    host = require_authorized_target(parsed.hostname, environ)
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def require_authorized_network(target: str, environ=None) -> str:
    """Validate a single IP or CIDR against a separate narrow network allowlist."""
    require_execution_enabled(environ)
    env = os.environ if environ is None else environ
    if env.get("BUGCRUSHER_CIDR_ACK") != NETWORK_ACKNOWLEDGEMENT:
        raise PermissionError(
            "Network scanning is disabled. Set BUGCRUSHER_AUTHORIZED_CIDRS and "
            "BUGCRUSHER_CIDR_ACK to the exact network authorization acknowledgement."
        )
    try:
        requested = ipaddress.ip_network(target, strict=False)
    except (ValueError, TypeError) as exc:
        raise ValueError("Network target must be an IP address or CIDR.") from exc

    minimum_prefix = 24 if requested.version == 4 else 64
    if requested.prefixlen < minimum_prefix:
        raise ValueError(f"Network targets broader than /{minimum_prefix} are rejected.")

    raw = env.get("BUGCRUSHER_AUTHORIZED_CIDRS", "")
    allowed_networks = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            allowed = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid authorized CIDR entry: {entry}") from exc
        allowed_minimum = 24 if allowed.version == 4 else 64
        if allowed.prefixlen < allowed_minimum:
            raise ValueError(f"Authorized network {entry} is broader than the allowed minimum scope.")
        allowed_networks.append(allowed)

    if not allowed_networks or not any(
        requested.version == allowed.version and requested.subnet_of(allowed)
        for allowed in allowed_networks
    ):
        raise PermissionError(f"Network target {requested} is outside the configured authorized CIDR scope.")
    return str(requested)


def require_intrusive_tests(environ=None) -> None:
    require_execution_enabled(environ)
    env = os.environ if environ is None else environ
    if (
        env.get("BUGCRUSHER_ENABLE_INTRUSIVE_TESTS") != "true"
        or env.get("BUGCRUSHER_INTRUSIVE_TEST_ACK") != INTRUSIVE_ACKNOWLEDGEMENT
    ):
        raise PermissionError(
            "Intrusive scanner profiles are disabled. Set the explicit enable flag and acknowledgement."
        )


def require_browser_credential_tests(environ=None) -> None:
    require_execution_enabled(environ)
    env = os.environ if environ is None else environ
    if (
        env.get("BUGCRUSHER_ENABLE_BROWSER_CREDENTIAL_TESTS") != "true"
        or env.get("BUGCRUSHER_BROWSER_CREDENTIAL_ACK") != BROWSER_ACKNOWLEDGEMENT
    ):
        raise PermissionError(
            "Browser credential extraction is disabled. Set the explicit enable flag and acknowledgement."
        )


def require_physical_tests(environ=None) -> None:
    require_execution_enabled(environ)
    env = os.environ if environ is None else environ
    if (
        env.get("BUGCRUSHER_ENABLE_PHYSICAL_TESTS") != "true"
        or env.get("BUGCRUSHER_PHYSICAL_TEST_ACK") != PHYSICAL_ACKNOWLEDGEMENT
    ):
        raise PermissionError(
            "Physical security test checklists are disabled. Set the explicit enable flag and acknowledgement."
        )
