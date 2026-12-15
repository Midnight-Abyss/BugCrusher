from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / "Skills" / "bounty-recon" / "scripts" / "scope_parser.py"
SPEC = spec_from_file_location("scope_parser", MODULE_PATH)
scope_parser = module_from_spec(SPEC)
SPEC.loader.exec_module(scope_parser)


def test_invalid_program_handles_are_rejected_before_network_requests():
    with patch.object(scope_parser.requests, "get") as request:
        assert scope_parser.parse_hackerone("../attacker", "token")["error"] == "Invalid program handle"
        assert scope_parser.parse_bugcrowd("name?admin=true")["error"] == "Invalid program handle"
        request.assert_not_called()

def test_program_handle_validation_rejects_non_strings_and_path_delimiters():
    invalid_handles = [None, 7, "", " ", "../target", "name?x=1", "name/child", "name%2fchild", "a" * 101]
    for handle in invalid_handles:
        assert scope_parser._valid_program_handle(handle) is False


def test_program_handle_validation_accepts_platform_slug_characters():
    for handle in ["shopify", "Acme_Research", "program-2026", "a"]:
        assert scope_parser._valid_program_handle(handle) is True

def test_provider_http_errors_are_not_reported_as_empty_scope():
    for parser, args in [
        (scope_parser.parse_hackerone, ("shopify", "token")),
        (scope_parser.parse_bugcrowd, ("shopify",)),
    ]:
        with patch.object(scope_parser.requests, "get") as request:
            request.return_value.status_code = 403
            result = parser(*args)
        assert result["error"] == "Provider returned HTTP 403"
        assert all(not assets for assets in result["asset_types"].values())
        request.return_value.close.assert_called_once()


def test_provider_exception_messages_are_not_exposed():
    for parser, args in [
        (scope_parser.parse_hackerone, ("shopify", "token")),
        (scope_parser.parse_bugcrowd, ("shopify",)),
    ]:
        with patch.object(
            scope_parser.requests,
            "get",
            side_effect=scope_parser.requests.Timeout("sensitive-request-detail"),
        ):
            result = parser(*args)
        assert result["error"] == "Provider request failed (Timeout)"
        assert "sensitive-request-detail" not in result["error"]


def test_malformed_provider_json_is_not_returned_as_empty_or_partial_scope():
    malformed_responses = [
        None,
        [],
        {"data": []},
        {"data": {"attributes": {"structured_scopes": [None]}}},
        {"data": {"attributes": {"structured_scopes": [{"asset_identifier": "example.com", "asset_type": 7}]}}},
    ]
    for payload in malformed_responses:
        with patch.object(scope_parser.requests, "get") as request:
            request.return_value.status_code = 200
            request.return_value.iter_content.return_value = [json.dumps(payload).encode("utf-8")]
            result = scope_parser.parse_hackerone("shopify", "token")
        assert result["error"] == "Provider returned malformed JSON structure"
        assert all(not assets for assets in result["asset_types"].values())
        assert result["out_of_scope"] == []


def test_malformed_bugcrowd_targets_are_not_reported_as_clean_scope():
    malformed_responses = [
        [],
        {"targets": {}},
        {"targets": [{"url": "example.com", "category": [], "in_scope": True}]},
    ]
    for payload in malformed_responses:
        with patch.object(scope_parser.requests, "get") as request:
            request.return_value.status_code = 200
            request.return_value.json.return_value = payload
            result = scope_parser.parse_bugcrowd("shopify")
        assert result["error"] == "Provider returned malformed JSON structure"
        assert all(not assets for assets in result["asset_types"].values())
        assert result["out_of_scope"] == []


def test_invalid_json_from_provider_is_normalized_without_partial_results():
    for parser, args in [
        (scope_parser.parse_hackerone, ("shopify", "token")),
        (scope_parser.parse_bugcrowd, ("shopify",)),
    ]:
        with patch.object(scope_parser.requests, "get") as request:
            request.return_value.status_code = 200
            request.return_value.iter_content.return_value = [b"{invalid-json"]
            result = parser(*args)
        assert result["error"] == "Provider returned malformed JSON structure"
        assert result["asset_types"] == {name: [] for name in scope_parser._ASSET_TYPES}


def test_provider_response_body_limit_is_enforced_while_streaming():
    for parser, args in [
        (scope_parser.parse_hackerone, ("shopify", "token")),
        (scope_parser.parse_bugcrowd, ("shopify",)),
    ]:
        with patch.object(scope_parser.requests, "get") as request:
            request.return_value.status_code = 200
            request.return_value.iter_content.return_value = [
                b"x" * (scope_parser.MAX_PROVIDER_RESPONSE_BYTES + 1)
            ]
            result = parser(*args)
        assert result["error"] == "Provider response exceeds the 2 MiB limit"
        request.return_value.close.assert_called_once()


def test_provider_responses_are_requested_as_bounded_streams():
    for parser, args in [
        (scope_parser.parse_hackerone, ("shopify", "token")),
        (scope_parser.parse_bugcrowd, ("shopify",)),
    ]:
        with patch.object(scope_parser.requests, "get") as request:
            request.return_value.status_code = 200
            request.return_value.iter_content.return_value = [
                b'{"data":{"attributes":{}}}' if parser is scope_parser.parse_hackerone else b'{"targets":[]}'
            ]
            parser(*args)
        assert request.call_args.kwargs["stream"] is True
        assert request.return_value.close.called


def test_hackerone_rejects_oversized_scope_collections_and_invalid_reward_ranges():
    payloads = [
        {"data": {"attributes": {"structured_scopes": [
            {"asset_identifier": "a", "asset_type": "URL", "eligible_for_submission": True},
            {"asset_identifier": "b", "asset_type": "URL", "eligible_for_submission": True},
        ]}}},
        {"data": {"attributes": {"reward_ranges": [
            {"severity": "high", "min_award": 500, "max_award": 100}
        ]}}},
        {"data": {"attributes": {"reward_ranges": [
            {"severity": "high", "min_award": "500", "max_award": 1000}
        ]}}},
    ]
    original_limit = scope_parser.MAX_PROVIDER_ASSETS
    scope_parser.MAX_PROVIDER_ASSETS = 1
    try:
        for payload in payloads:
            with patch.object(scope_parser.requests, "get") as request:
                request.return_value.status_code = 200
                request.return_value.iter_content.return_value = [json.dumps(payload).encode()]
                result = scope_parser.parse_hackerone("shopify", "token")
            assert result["error"] == "Provider returned malformed JSON structure"
            assert result["out_of_scope"] == []
            assert all(not assets for assets in result["asset_types"].values())
    finally:
        scope_parser.MAX_PROVIDER_ASSETS = original_limit


def test_provider_asset_identifiers_have_a_field_size_ceiling():
    payload = {"targets": [{
        "url": "x" * (scope_parser.MAX_PROVIDER_FIELD_CHARS + 1),
        "category": "web",
        "in_scope": True,
    }]}
    with patch.object(scope_parser.requests, "get") as request:
        request.return_value.status_code = 200
        request.return_value.iter_content.return_value = [json.dumps(payload).encode()]
        result = scope_parser.parse_bugcrowd("shopify")
    assert result["error"] == "Provider returned malformed JSON structure"
    assert all(not assets for assets in result["asset_types"].values())

def test_reward_amount_validation_rejects_extreme_integer_overflow():
    assert scope_parser._valid_reward_amount(0)
    assert scope_parser._valid_reward_amount(1000)
    assert not scope_parser._valid_reward_amount(-1)
    assert not scope_parser._valid_reward_amount(True)
    assert not scope_parser._valid_reward_amount(float("inf"))
    assert not scope_parser._valid_reward_amount(float("nan"))
    assert not scope_parser._valid_reward_amount(10 ** 10000)
