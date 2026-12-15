from importlib.util import module_from_spec, spec_from_file_location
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
