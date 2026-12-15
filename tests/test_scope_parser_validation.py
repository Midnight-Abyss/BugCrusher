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
