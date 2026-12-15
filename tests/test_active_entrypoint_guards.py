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


    def test_hunt_engine_subprocess_honors_stop_marker_before_launch(self):
        module = load_script("bugcrusher_stop_marker_hunt_test", "hunt_engine.py")
        hunter = object.__new__(module.BugCrusher)
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "STOP"
            marker.write_text("stop", encoding="utf-8")
            with patch.dict(os.environ, {"BUGCRUSHER_KILL_SWITCH_FILE": str(marker)}, clear=True):
                with patch.object(module.subprocess, "run") as run:
                    with self.assertRaises(PermissionError):
                        hunter._safe_subprocess(["echo", "must-not-run"])
                    run.assert_not_called()

    def test_hunt_engine_stops_and_terminates_running_process_group(self):
        module = load_script("bugcrusher_active_process_stop_test", "hunt_engine.py")
        hunter = object.__new__(module.BugCrusher)
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "STOP"
            environment = {"BUGCRUSHER_KILL_SWITCH_FILE": str(marker)}
            class FakeProcess:
                pid = 4242
                returncode = None
                def __init__(self):
                    self.communicate_calls = 0
                    self.terminated = False
                def poll(self):
                    return self.returncode
                def communicate(self, timeout=None):
                    self.communicate_calls += 1
                    if self.communicate_calls == 1:
                        marker.write_text("stop", encoding="utf-8")
                        raise module.subprocess.TimeoutExpired(["fake"], timeout)
                    self.returncode = -15
                    return (b"", b"")
                def terminate(self):
                    self.terminated = True
                    self.returncode = -15
                def kill(self):
                    self.returncode = -9
            fake = FakeProcess()
            with patch.dict(os.environ, environment, clear=True):
                with patch.object(module.subprocess, "Popen", return_value=fake):
                    with patch.object(module.os, "killpg", side_effect=lambda _pid, _sig: fake.terminate()):
                        with self.assertRaises(PermissionError):
                            hunter._safe_subprocess(["fake-child"], timeout=5)
            self.assertTrue(fake.terminated)
            self.assertGreaterEqual(fake.communicate_calls, 2)

    def test_hunt_engine_timeout_terminates_running_process_group(self):
        module = load_script("bugcrusher_timeout_process_group_test", "hunt_engine.py")
        hunter = object.__new__(module.BugCrusher)
        class FakeProcess:
            pid = 4343
            returncode = None
            terminated = False
            def poll(self):
                return self.returncode
            def communicate(self, timeout=None):
                if self.returncode is None:
                    raise module.subprocess.TimeoutExpired(["fake"], timeout)
                return (b"", b"")
            def terminate(self):
                self.terminated = True
                self.returncode = -15
            def kill(self):
                self.returncode = -9
        fake = FakeProcess()
        with patch.dict(os.environ, {}, clear=True):
            with patch.object(module.subprocess, "Popen", return_value=fake):
                with patch.object(module.os, "killpg", side_effect=lambda _pid, _sig: fake.terminate()):
                    result = hunter._safe_subprocess(["fake-child"], timeout=0.01)
        self.assertIsNone(result)
        self.assertTrue(fake.terminated)

    def test_hunt_engine_rejects_unbounded_subprocess_arguments_before_launch(self):
        module = load_script("bugcrusher_subprocess_argument_bounds_test", "hunt_engine.py")
        hunter = object.__new__(module.BugCrusher)
        with patch.dict(os.environ, {}, clear=True):
            with patch.object(module.subprocess, "Popen") as popen:
                with self.assertRaises(ValueError):
                    hunter._safe_subprocess(["echo", "bad\x00argument"])
                with self.assertRaises(ValueError):
                    hunter._safe_subprocess(["echo"] * 129)
                popen.assert_not_called()

    def test_hunt_engine_bounds_captured_subprocess_output(self):
        module = load_script("bugcrusher_subprocess_output_bounds_test", "hunt_engine.py")
        hunter = object.__new__(module.BugCrusher)
        command = [
            sys.executable, "-c",
            "import sys; sys.stdout.write('x' * (2 * 1024 * 1024)); sys.stderr.write('y' * (2 * 1024 * 1024))"
        ]
        with patch.dict(os.environ, {}, clear=True):
            result = hunter._safe_subprocess(command, timeout=5, capture=True)
        self.assertIsNone(result)

    def test_hunt_engine_returns_bounded_captured_output(self):
        module = load_script("bugcrusher_subprocess_output_success_test", "hunt_engine.py")
        hunter = object.__new__(module.BugCrusher)
        command = [sys.executable, "-c", "import sys; sys.stdout.write('ok'); sys.stderr.write('warn')"]
        with patch.dict(os.environ, {}, clear=True):
            result = hunter._safe_subprocess(command, timeout=5, capture=True)
        self.assertEqual(result.stdout, b"ok")
        self.assertEqual(result.stderr, b"warn")

    def test_hunt_engine_v4_bounds_captured_subprocess_output(self):
        module = load_script("bugcrusher_v4_subprocess_output_bounds_test", "hunt_engine_v4.py")
        hunter = object.__new__(module.BugCrusher)
        command = [
            sys.executable, "-c",
            "import sys; sys.stdout.write('x' * (2 * 1024 * 1024)); sys.stderr.write('y' * (2 * 1024 * 1024))"
        ]
        with patch.dict(os.environ, {}, clear=True):
            result = hunter._safe_subprocess(command, timeout=5, capture=True)
        self.assertIsNone(result)

    def test_recon_port_scan_stops_between_socket_operations(self):
        module = load_script("bugcrusher_stop_marker_recon_test", "recon_agent.py")
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "STOP"
            environment = {
                "BUGCRUSHER_KILL_SWITCH_FILE": str(marker),
                "BUGCRUSHER_AUTHORIZED_CIDRS": "192.0.2.0/24",
                "BUGCRUSHER_CIDR_ACK": "I_HAVE_WRITTEN_AUTHORIZATION_FOR_NETWORKS",
                "BUGCRUSHER_ENABLE_INTRUSIVE_TESTS": "true",
                "BUGCRUSHER_INTRUSIVE_TEST_ACK": "I_HAVE_APPROVED_INTRUSIVE_TESTS",
            }
            class FakeSocket:
                calls = 0
                closed = 0
                def settimeout(self, _timeout):
                    pass
                def connect_ex(self, _address):
                    self.calls += 1
                    marker.write_text("stop", encoding="utf-8")
                    return 1
                def close(self):
                    self.closed += 1

            fake = FakeSocket()
            with patch.dict(os.environ, environment, clear=True):
                with patch.object(module.socket, "socket", return_value=fake):
                    with self.assertRaises(PermissionError):
                        module.port_scan("192.0.2.10", ports=(80, 443))
            self.assertEqual(fake.calls, 1)
            self.assertEqual(fake.closed, 1)


    def test_hunt_engine_v4_stops_and_terminates_running_process_group(self):
        module = load_script("bugcrusher_v4_active_process_stop_test", "hunt_engine_v4.py")
        hunter = object.__new__(module.BugCrusher)
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "STOP"

            class FakeProcess:
                pid = 4545
                returncode = None

                def __init__(self):
                    self.communicate_calls = 0
                    self.terminated = False

                def communicate(self, timeout=None):
                    self.communicate_calls += 1
                    if self.communicate_calls == 1:
                        marker.write_text("stop", encoding="utf-8")
                        raise module.subprocess.TimeoutExpired(["fake"], timeout)
                    self.returncode = -15
                    return (b"", b"")

                def terminate(self):
                    self.terminated = True
                    self.returncode = -15

                def kill(self):
                    self.returncode = -9

            fake = FakeProcess()
            environment = {"BUGCRUSHER_KILL_SWITCH_FILE": str(marker)}
            with patch.dict(os.environ, environment, clear=True):
                with patch.object(module.subprocess, "Popen", return_value=fake):
                    with patch.object(module.os, "killpg",
                                      side_effect=lambda _pid, _sig: fake.terminate()):
                        with self.assertRaises(PermissionError):
                            hunter._safe_subprocess(["fake-child"], timeout=5)
            self.assertTrue(fake.terminated)
            self.assertGreaterEqual(fake.communicate_calls, 2)

    def test_hunt_engine_v4_rejects_unbounded_subprocess_timeouts(self):
        module = load_script("bugcrusher_v4_timeout_bounds_test", "hunt_engine_v4.py")
        hunter = object.__new__(module.BugCrusher)
        with patch.dict(os.environ, {}, clear=True):
            with patch.object(module.subprocess, "Popen") as popen:
                for timeout in (None, True, float("nan"), float("inf"), 301):
                    with self.subTest(timeout=timeout):
                        with self.assertRaises(ValueError):
                            hunter._safe_subprocess(["fake-child"], timeout=timeout)
                popen.assert_not_called()


    def test_v4_hunt_subprocess_does_not_inherit_stdin_or_file_descriptors(self):
        module = load_script("bugcrusher_v4_subprocess_fd_test", "hunt_engine_v4.py")
        hunter = object.__new__(module.BugCrusher)

        class CompletedProcess:
            pid = 9999
            returncode = 0

            def communicate(self, timeout=None):
                return (b"ok", b"")

        fake = CompletedProcess()
        with patch.object(module, "require_execution_enabled"):
            with patch.object(module.subprocess, "Popen", return_value=fake) as popen:
                result = hunter._safe_subprocess(["fake-tool"], timeout=1)

        self.assertEqual(result.returncode, 0)
        kwargs = popen.call_args.kwargs
        self.assertIs(kwargs["stdin"], module.subprocess.DEVNULL)
        self.assertIs(kwargs["close_fds"], True)
        self.assertIs(kwargs["shell"], False)

    def test_v4_hunt_subprocess_does_not_inherit_stdin_or_file_descriptors(self):
        module = load_script("bugcrusher_v4_subprocess_fd_test", "hunt_engine_v4.py")
        hunter = object.__new__(module.BugCrusher)

        class CompletedProcess:
            pid = 9999
            returncode = 0

            def communicate(self, timeout=None):
                return (b"ok", b"")

        fake = CompletedProcess()
        with patch.object(module, "require_execution_enabled"):
            with patch.object(module.subprocess, "Popen", return_value=fake) as popen:
                result = hunter._safe_subprocess(["fake-tool"], timeout=1)

        self.assertEqual(result.returncode, 0)
        kwargs = popen.call_args.kwargs
        self.assertIs(kwargs["stdin"], module.subprocess.DEVNULL)
        self.assertIs(kwargs["close_fds"], True)
        self.assertIs(kwargs["shell"], False)


    def test_v4_hunt_subprocess_rejects_unbounded_or_malformed_argv(self):
        module = load_script("bugcrusher_v4_argv_bounds_test", "hunt_engine_v4.py")
        hunter = object.__new__(module.BugCrusher)
        invalid_vectors = (
            "echo unsafe",
            [],
            ["echo", ""],
            ["echo", "bad\x00argument"],
            ["echo", "x" * 4097],
            ["echo"] * 129,
            ["echo", 7],
        )
        with patch.object(module, "require_execution_enabled"):
            with patch.object(module.subprocess, "Popen") as popen:
                for argv in invalid_vectors:
                    with self.subTest(argv=repr(argv)[:80]):
                        with self.assertRaises(ValueError):
                            hunter._safe_subprocess(argv, timeout=1)
                with self.assertRaises(ValueError):
                    hunter._safe_subprocess(["echo", "ok"], timeout=1, capture=1)
                popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()


    def test_scada_modbus_requires_intrusive_ack_before_socket_creation(self):
        module = load_script(
            "bugcrusher_scada_modbus_guard_test",
            "Skills/scada-strike/scripts/scada_strike.py",
        )
        scoped = {
            "BUGCRUSHER_AUTHORIZED_CIDRS": "192.0.2.0/24",
            "BUGCRUSHER_CIDR_ACK": "I_HAVE_WRITTEN_AUTHORIZATION_FOR_NETWORKS",
        }
        with patch.dict(os.environ, scoped, clear=True):
            scanner = module.ModbusScanner("192.0.2.10")
            with patch.object(module.socket, "socket") as socket_factory:
                with self.assertRaises(PermissionError):
                    scanner.read_holding_registers()
                socket_factory.assert_not_called()
