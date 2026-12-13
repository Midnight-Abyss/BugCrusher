#!/usr/bin/env python3
"""Cloud Strike placeholder.

The former file ended inside a class docstring and could not be imported or
compiled. No cloud enumeration implementation is currently available.

This module deliberately performs no credential discovery, cloud API calls,
or network requests. Do not treat its presence as evidence of cloud scanning.
"""


class CloudStrike:
    """Explicitly unavailable cloud enumeration adapter."""

    SUPPORTED_PROVIDERS = frozenset({"aws", "gcp", "azure"})

    @classmethod
    def capability_report(cls) -> dict:
        """Expose the disabled integration state without probing cloud APIs."""
        return {
            "available": False,
            "network_enabled": False,
            "credential_discovery_enabled": False,
            "supported_providers": sorted(cls.SUPPORTED_PROVIDERS),
            "reason": "Provider-specific cloud enumeration adapters are not implemented.",
        }

    def __init__(self, provider: str, region: str | None = None) -> None:
        normalized = provider.strip().lower() if isinstance(provider, str) else ""
        if normalized not in self.SUPPORTED_PROVIDERS:
            raise ValueError("provider must be one of: aws, gcp, azure")
        self.provider = normalized
        self.region = region
        raise NotImplementedError(
            "Cloud Strike is a placeholder; cloud enumeration is not implemented."
        )
