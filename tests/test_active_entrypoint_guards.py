import importlib.util
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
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



    def test_graphql_read_probes_require_intrusive_ack_before_http(self):
        module = load_script(
            "bugcrusher_graphql_read_probe_guard_test",
            "Skills/graphql-assassin/scripts/graphql_assassin.py",
        )
        scoped = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.test",
            "BUGCRUSHER_SCOPE_ACK": "I_HAVE_WRITTEN_AUTHORIZATION",
        }
        with patch.dict(os.environ, scoped, clear=True):
            client = module.GraphQLAssassin("https://example.test/graphql")
            with patch.object(client.session, "post") as post:
                for probe in (
                    client.introspect,
                    lambda: client.field_duplication("{ viewer { id } }"),
                    client.trace_test,
                    client.sdl_enum,
                ):
                    with self.assertRaises(PermissionError):
                        probe()
                post.assert_not_called()

    def test_blind_baseline_requires_intrusive_ack_before_http(self):
        module = load_script(
            "bugcrusher_blind_baseline_guard_test",
            "Skills/blind-hunter/scripts/blind_test_engine.py",
        )
        scoped = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.test",
            "BUGCRUSHER_SCOPE_ACK": "I_HAVE_WRITTEN_AUTHORIZATION",
        }
        with patch.dict(os.environ, scoped, clear=True), tempfile.TemporaryDirectory() as temp:
            client = module.BlindTester(
                "https://example.test/", db_path=str(Path(temp) / "blind.sqlite")
            )
            with patch.object(client.session, "get") as get:
                with self.assertRaises(PermissionError):
                    client.measure_baseline("q")
                get.assert_not_called()


    def test_scheduled_hunt_agent_requires_intrusive_ack_before_engine_import(self):
        module = load_script(
            "bugcrusher_scheduled_hunt_guard_test",
            "hunt_agent.py",
        )
        scoped = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.test",
            "BUGCRUSHER_SCOPE_ACK": "I_HAVE_WRITTEN_AUTHORIZATION",
        }
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, scoped, clear=True):
            with patch.object(module, "DATA_DIR", Path(temp) / "data"), patch.object(
                module, "REPORTS_DIR", str(Path(temp) / "reports")
            ):
                agent = module.HuntAgent()
                with self.assertRaises(PermissionError):
                    agent.run_hunt("example.test")

    def test_primary_hunt_engines_require_intrusive_ack_before_active_recon(self):
        scoped = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.test",
            "BUGCRUSHER_SCOPE_ACK": "I_HAVE_WRITTEN_AUTHORIZATION",
        }
        for relative_path in ("hunt_engine.py", "hunt_engine_v4.py"):
            with self.subTest(engine=relative_path), tempfile.TemporaryDirectory() as temp:
                module = load_script(
                    f"bugcrusher_recon_guard_{relative_path.replace('.', '_')}",
                    relative_path,
                )
                with patch.object(module, "REPORTS_DIR", str(Path(temp) / "reports")), patch.object(
                    module, "WORKSPACE", str(Path(temp) / "workspace")
                ), patch.dict(os.environ, scoped, clear=True):
                    if hasattr(module, "DATA_DIR"):
                        with patch.object(module, "DATA_DIR", str(Path(temp) / "data")):
                            hunter = module.BugCrusher()
                            with patch.object(hunter, "_safe_subprocess", side_effect=AssertionError("network action reached")):
                                with self.assertRaises(PermissionError):
                                    hunter.recon("example.test")
                    else:
                        hunter = module.BugCrusher()
                        with patch.object(hunter, "_safe_subprocess", side_effect=AssertionError("network action reached")):
                            with self.assertRaises(PermissionError):
                                hunter.recon("example.test")


    def test_physical_ops_is_approval_gated_and_non_executing(self):
        module = load_script(
            "bugcrusher_physical_ops_guard_test",
            "Skills/physical-ops/scripts/physical_ops.py",
        )
        output = StringIO()
        with patch.dict(os.environ, {}, clear=True), patch.object(sys, "argv", ["physical_ops.py", "badusb"]):
            with redirect_stdout(output):
                result = module.main()
        self.assertEqual(result, 2)
        self.assertIn("[BLOCKED]", output.getvalue())


if __name__ == "__main__":
    unittest.main()
