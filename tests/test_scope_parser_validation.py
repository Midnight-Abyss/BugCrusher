from unittest.mock import patch

from Skills.bounty_recon.scripts.scope_parser import parse_bugcrowd, parse_hackerone


def test_invalid_program_handles_are_rejected_before_network_requests():
    with patch("Skills.bounty_recon.scripts.scope_parser.requests.get") as request:
        assert parse_hackerone("../attacker", "token")["error"] == "Invalid program handle"
        assert parse_bugcrowd("name?admin=true")["error"] == "Invalid program handle"
        assert parse_hackerone("valid-name", "token")["program"] == "valid-name"
        request.assert_not_called()
