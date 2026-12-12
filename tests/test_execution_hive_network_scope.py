import importlib.util
import os
import socket
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location(
    "bugcrusher_execution_hive_network_scope",
    ROOT / "Skills/execution-hive/scripts/exec_hive.py",
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ExecutionHiveNetworkScopeTests(unittest.TestCase):
    def setUp(self):
        self.hive = module.ExecutionHive()
        self.env = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.test",
            "BUGCRUSHER_SCOPE_ACK": "I_HAVE_WRITTEN_AUTHORIZATION",
            "BUGCRUSHER_ENABLE_INTRUSIVE_TESTS": "true",
            "BUGCRUSHER_INTRUSIVE_TEST_ACK": "I_HAVE_APPROVED_INTRUSIVE_TESTS",
            "BUGCRUSHER_AUTHORIZED_CIDRS": "192.0.2.0/24",
            "BUGCRUSHER_CIDR_ACK": "I_HAVE_WRITTEN_AUTHORIZATION_FOR_NETWORKS",
        }
        self.in_scope_dns = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.10", 0))
        ]

    def test_nmap_scans_resolved_ip_not_re_resolved_hostname(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(module.socket, "getaddrinfo", return_value=self.in_scope_dns),
            patch.object(
                module.subprocess,
                "run",
                return_value=SimpleNamespace(stdout="<nmaprun/>", returncode=0),
            ) as run,
        ):
            result = self.hive.run_nmap("https://example.test/")

        self.assertEqual(result, ["<nmaprun/>"])
        command = run.call_args.args[0]
        self.assertEqual(command[-1], "192.0.2.10")
        self.assertNotIn("example.test", command)

    def test_nmap_requires_separate_cidr_acknowledgement(self):
        env = dict(self.env)
        env.pop("BUGCRUSHER_CIDR_ACK")
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(module.socket, "getaddrinfo", return_value=self.in_scope_dns),
            patch.object(module.subprocess, "run") as run,
        ):
            with self.assertRaises(PermissionError):
                self.hive.run_nmap("example.test")
        run.assert_not_called()

    def test_nmap_rejects_mixed_in_scope_and_out_of_scope_dns_answers(self):
        mixed = self.in_scope_dns + [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("198.51.100.20", 0))
        ]
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(module.socket, "getaddrinfo", return_value=mixed),
            patch.object(module.subprocess, "run") as run,
        ):
            with self.assertRaises(PermissionError):
                self.hive.run_nmap("example.test")
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
