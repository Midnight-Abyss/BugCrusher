#!/usr/bin/env python3
"""
BugCrusher — Program Scope Parser
Parses HackerOne + Bugcrowd program scopes from API/JSON responses.
"""

import argparse
import json
import math
import os
import re
from datetime import datetime

import requests

H1_API = "https://api.hackerone.com/v1"
BC_API = "https://bugcrowd.com"
MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024
PROVIDER_RESPONSE_CHUNK_BYTES = 64 * 1024
MAX_PROVIDER_ASSETS = 10_000
MAX_PROVIDER_FIELD_CHARS = 4_096
MAX_PROVIDER_REWARD_SEVERITY_CHARS = 64
_ASSET_TYPES = ("api", "web", "mobile", "code", "infrastructure")


def _empty_result(handle: str, platform: str) -> dict:
    return {
        "program": handle,
        "platform": platform,
        "asset_types": {name: [] for name in _ASSET_TYPES},
        "out_of_scope": [],
        "rewards": {},
        "last_activity": None,
        "bounty_availability": True,
    }


def _valid_program_handle(handle: str) -> bool:
    """Accept only a platform slug; never let caller input alter the request path."""
    return isinstance(handle, str) and re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", handle
    ) is not None


def _is_object_list(value) -> bool:
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def _bounded_provider_text(value, maximum: int) -> bool:
    return isinstance(value, str) and len(value) <= maximum


def _valid_reward_amount(value) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value) and value >= 0
    except OverflowError:
        # math.isfinite() converts integers to float; enormous integers can
        # overflow that conversion and must be treated as malformed provider data.
        return False


class _ProviderResponseError(Exception):
    pass


def _read_provider_json(response):
    """Read provider JSON incrementally with a strict decompressed-body ceiling."""
    chunks = []
    total_bytes = 0
    try:
        iterator = response.iter_content(chunk_size=PROVIDER_RESPONSE_CHUNK_BYTES)
        for chunk in iterator:
            if not chunk:
                continue
            if not isinstance(chunk, (bytes, bytearray)):
                raise _ProviderResponseError("Provider returned an invalid response stream")
            total_bytes += len(chunk)
            if total_bytes > MAX_PROVIDER_RESPONSE_BYTES:
                raise _ProviderResponseError("Provider response exceeds the 2 MiB limit")
            chunks.append(bytes(chunk))
        return json.loads(b"".join(chunks).decode("utf-8"))
    except _ProviderResponseError:
        raise
    except (AttributeError, TypeError) as exc:
        raise _ProviderResponseError("Provider returned an invalid response stream") from exc


def _malformed(result: dict) -> dict:
    """Return a clean failure result; never expose partially parsed scope as complete."""
    result["asset_types"] = {name: [] for name in _ASSET_TYPES}
    result["out_of_scope"] = []
    result["rewards"] = {}
    result["last_activity"] = None
    result["bounty_availability"] = True
    result["error"] = "Provider returned malformed JSON structure"
    return result


def parse_hackerone(handle: str, api_key: str = None) -> dict:
    """Parse HackerOne program scope without treating malformed data as empty scope."""
    result = _empty_result(handle, "hackerone")
    if not _valid_program_handle(handle):
        result["error"] = "Invalid program handle"
        return result
    try:
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        resp = requests.get(
            f"{H1_API}/programs/{handle}",
            headers=headers,
            timeout=10,
            stream=True,
        )
        if resp.status_code != 200:
            result["error"] = f"Provider returned HTTP {resp.status_code}"
            resp.close()
            return result
        try:
            payload = _read_provider_json(resp)
        finally:
            resp.close()
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return _malformed(result)
        attrs = payload["data"].get("attributes", {})
        if not isinstance(attrs, dict):
            return _malformed(result)
        scopes = attrs.get("structured_scopes", [])
        rewards = attrs.get("reward_ranges", [])
        if (
            not _is_object_list(scopes)
            or not _is_object_list(rewards)
            or len(scopes) > MAX_PROVIDER_ASSETS
            or len(rewards) > MAX_PROVIDER_ASSETS
        ):
            return _malformed(result)

        parsed_assets = {name: [] for name in _ASSET_TYPES}
        parsed_out_of_scope = []
        parsed_rewards = {}
        for asset in scopes:
            identifier = asset.get("asset_identifier", "")
            asset_type = asset.get("asset_type", "")
            eligible = asset.get("eligible_for_submission", True)
            if (
                not _bounded_provider_text(identifier, MAX_PROVIDER_FIELD_CHARS)
                or not _bounded_provider_text(asset_type, 128)
                or not isinstance(eligible, bool)
            ):
                return _malformed(result)
            category = asset_type.lower()
            if not eligible:
                parsed_out_of_scope.append(identifier)
            elif "api" in category:
                parsed_assets["api"].append(identifier)
            elif "url" in category or "website" in category:
                parsed_assets["web"].append(identifier)
            elif "mobile" in category:
                parsed_assets["mobile"].append(identifier)
            elif "source" in category or "github" in category:
                parsed_assets["code"].append(identifier)
            else:
                parsed_assets["infrastructure"].append(identifier)

        for tier in rewards:
            severity = tier.get("severity", "")
            minimum = tier.get("min_award", 0)
            maximum = tier.get("max_award", 0)
            if (
                not _bounded_provider_text(severity, MAX_PROVIDER_REWARD_SEVERITY_CHARS)
                or not _valid_reward_amount(minimum)
                or not _valid_reward_amount(maximum)
                or minimum > maximum
            ):
                return _malformed(result)
            parsed_rewards[severity.lower()] = {"min": minimum, "max": maximum}

        activity = attrs.get("last_activity_at")
        bounty = attrs.get("offers_bounties", True)
        if activity is not None and not isinstance(activity, str):
            return _malformed(result)
        if not isinstance(bounty, bool):
            return _malformed(result)
        result["asset_types"] = parsed_assets
        result["out_of_scope"] = parsed_out_of_scope
        result["rewards"] = parsed_rewards
        result["last_activity"] = activity
        result["bounty_availability"] = bounty
    except _ProviderResponseError as exc:
        result["error"] = str(exc)
    except (ValueError, TypeError, json.JSONDecodeError):
        return _malformed(result)
    except Exception as exc:
        result["error"] = f"Provider request failed ({type(exc).__name__})"
    return result


def parse_bugcrowd(handle: str) -> dict:
    """Parse Bugcrowd program scope via its JSON endpoint."""
    result = _empty_result(handle, "bugcrowd")
    if not _valid_program_handle(handle):
        result["error"] = "Invalid program handle"
        return result
    try:
        resp = requests.get(
            f"{BC_API}/api/v1/programs/{handle}", timeout=10, stream=True
        )
        if resp.status_code != 200:
            result["error"] = f"Provider returned HTTP {resp.status_code}"
            resp.close()
            return result
        try:
            payload = _read_provider_json(resp)
        finally:
            resp.close()
        if not isinstance(payload, dict):
            return _malformed(result)
        targets = payload.get("targets", [])
        if not _is_object_list(targets) or len(targets) > MAX_PROVIDER_ASSETS:
            return _malformed(result)

        parsed_assets = {name: [] for name in _ASSET_TYPES}
        parsed_out_of_scope = []
        for asset in targets:
            identifier = asset.get("url", "")
            category = asset.get("category", "")
            in_scope = asset.get("in_scope", True)
            if (
                not _bounded_provider_text(identifier, MAX_PROVIDER_FIELD_CHARS)
                or not _bounded_provider_text(category, 128)
                or not isinstance(in_scope, bool)
            ):
                return _malformed(result)
            normalized_category = category.lower()
            if not in_scope:
                parsed_out_of_scope.append(identifier)
            elif "api" in normalized_category:
                parsed_assets["api"].append(identifier)
            elif "web" in normalized_category:
                parsed_assets["web"].append(identifier)
            elif "mobile" in normalized_category:
                parsed_assets["mobile"].append(identifier)
            else:
                parsed_assets["infrastructure"].append(identifier)

        bounty = payload.get("bounty_available", True)
        activity = payload.get("last_activity")
        if not isinstance(bounty, bool) or (activity is not None and not isinstance(activity, str)):
            return _malformed(result)
        result["asset_types"] = parsed_assets
        result["out_of_scope"] = parsed_out_of_scope
        result["bounty_availability"] = bounty
        result["last_activity"] = activity
    except _ProviderResponseError as exc:
        result["error"] = str(exc)
    except (ValueError, TypeError, json.JSONDecodeError):
        return _malformed(result)
    except Exception as exc:
        result["error"] = f"Provider request failed ({type(exc).__name__})"
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="BugCrusher Scope Parser")
    parser.add_argument("--platform", "--program", dest="platform", choices=["hackerone", "bugcrowd"], required=True)
    parser.add_argument("--handle", required=True, help="Program handle (e.g. 'shopify')")
    parser.add_argument("--api-key", default=os.environ.get("HACKERONE_API_KEY"))
    parser.add_argument("--output", choices=["json", "text"], default="json")
    args = parser.parse_args()
    parsed = parse_hackerone(args.handle, args.api_key) if args.platform == "hackerone" else parse_bugcrowd(args.handle)
    if args.output == "json":
        print(json.dumps(parsed, indent=2))
    else:
        print(f"Program: {parsed['program']} ({parsed['platform']})")
        print(f"Bounty Available: {parsed['bounty_availability']}")
        print("\nIn-Scope Assets:")
        for category, assets in parsed["asset_types"].items():
            if assets:
                print(f"  [{category.upper()}]")
                for asset in assets:
                    print(f"    - {asset}")
        print(f"\nOut-of-Scope ({len(parsed['out_of_scope'])}):")
        for asset in parsed["out_of_scope"][:10]:
            print(f"  - {asset}")
        print(f"\nRewards: {parsed['rewards']}")
