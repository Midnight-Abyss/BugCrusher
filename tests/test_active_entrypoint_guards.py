import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_script(name: str, relative_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {relative_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ActiveEntryPointGuardTests(unittest.TestCase):
    def test_execution_hive_fails_closed_before_scanner_execution(self):
        module = load_script(
            "bugcrusher_execution_hive_guard_test",
            "Skills/execution-hive/scripts/exec_hive.py",
        )
        hive = module.ExecutionHive()
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PermissionError):
                hive.run_nmap("example.com")

    def test_network_deep_requires_intrusive_ack_before_network_actions(self):
        module = load_script(
            "bugcrusher_network_deep_guard_test",
            "Skills/network-deep/scripts/network_deep.py",
        )
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PermissionError):
                module.deep_scan("192.0.2.0/24")

    def test_scada_requires_cidr_scope_and_intrusive_ack(self):
        module = load_script(
            "bugcrusher_scada_guard_test",
            "Skills/scada-strike/scripts/scada_strike.py",
        )
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PermissionError):
                module.S7Scanner("192.0.2.10")

        scoped = {
            "BUGCRUSHER_AUTHORIZED_CIDRS": "192.0.2.0/24",
            "BUGCRUSHER_CIDR_ACK": "I_HAVE_WRITTEN_AUTHORIZATION_FOR_NETWORKS",
        }
        with patch.dict(os.environ, scoped, clear=True):
            scanner = module.S7Scanner("192.0.2.10")
            with self.assertRaises(PermissionError):
                scanner.probe()

    def test_graphql_assassin_rejects_out_of_scope_endpoint(self):
        module = load_script(
            "bugcrusher_graphql_guard_test",
            "Skills/graphql-assassin/scripts/graphql_assassin.py",
        )
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PermissionError):
                module.GraphQLAssassin("https://outside.example.test/graphql")

    def test_blind_tester_rejects_out_of_scope_endpoint(self):
        module = load_script(
            "bugcrusher_blind_guard_test",
            "Skills/blind-hunter/scripts/blind_test_engine.py",
        )
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PermissionError):
                module.BlindTester("https://outside.example.test/")


if __name__ == "__main__":
    unittest.main()
