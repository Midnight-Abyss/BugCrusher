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
