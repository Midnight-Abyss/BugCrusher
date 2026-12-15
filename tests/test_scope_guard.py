import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from scope_guard import (
    ACKNOWLEDGEMENT,
    BROWSER_ACKNOWLEDGEMENT,
    INTRUSIVE_ACKNOWLEDGEMENT,
    NETWORK_ACKNOWLEDGEMENT,
    PHYSICAL_ACKNOWLEDGEMENT,
    is_authorized_target,
    load_authorized_scope,
    normalize_domain,
    require_authorized_target,
    require_authorized_url,
    require_authorized_network,
    require_intrusive_tests,
    require_browser_credential_tests,
    require_physical_tests,
    require_execution_enabled,
)


class ScopeGuardTests(unittest.TestCase):
    def test_operator_kill_switch_blocks_all_guarded_execution(self):
        scoped = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.com",
            "BUGCRUSHER_SCOPE_ACK": ACKNOWLEDGEMENT,
            "BUGCRUSHER_AUTHORIZED_CIDRS": "192.0.2.0/24",
            "BUGCRUSHER_CIDR_ACK": NETWORK_ACKNOWLEDGEMENT,
            "BUGCRUSHER_ENABLE_INTRUSIVE_TESTS": "true",
            "BUGCRUSHER_INTRUSIVE_TEST_ACK": INTRUSIVE_ACKNOWLEDGEMENT,
            "BUGCRUSHER_ENABLE_BROWSER_CREDENTIAL_TESTS": "true",
            "BUGCRUSHER_BROWSER_CREDENTIAL_ACK": BROWSER_ACKNOWLEDGEMENT,
            "BUGCRUSHER_ENABLE_PHYSICAL_TESTS": "true",
            "BUGCRUSHER_PHYSICAL_TEST_ACK": PHYSICAL_ACKNOWLEDGEMENT,
            "BUGCRUSHER_KILL_SWITCH": "true",
        }
        guarded_calls = (
            lambda: require_authorized_target("example.com", scoped),
            lambda: require_authorized_url("https://example.com/", scoped),
            lambda: require_authorized_network("192.0.2.10", scoped),
            lambda: require_intrusive_tests(scoped),
            lambda: require_browser_credential_tests(scoped),
            lambda: require_physical_tests(scoped),
        )
        for call in guarded_calls:
            with self.subTest(call=call), self.assertRaises(PermissionError):
                call()

    def test_marker_file_kill_switch_halts_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "STOP"
            env = {"BUGCRUSHER_KILL_SWITCH_FILE": str(marker)}
            require_execution_enabled(env)
            marker.write_text("operator stop", encoding="utf-8")
            with self.assertRaises(PermissionError):
                require_execution_enabled(env)

    def test_marker_file_verification_errors_fail_closed(self):
        env = {"BUGCRUSHER_KILL_SWITCH_FILE": "/protected/STOP"}
        with patch("scope_guard.os.lstat", side_effect=PermissionError("denied")):
            with self.assertRaisesRegex(PermissionError, "could not be verified"):
                require_execution_enabled(env)

    def test_exact_domain_and_subdomains_are_in_scope(self):
        allowed = {"example.com"}
        self.assertTrue(is_authorized_target("example.com", allowed))
        self.assertTrue(is_authorized_target("api.example.com", allowed))
        self.assertTrue(is_authorized_target("deep.api.example.com", allowed))

    def test_suffix_lookalike_is_not_in_scope(self):
        self.assertFalse(is_authorized_target("example.com.attacker.test", {"example.com"}))
        self.assertFalse(is_authorized_target("notexample.com", {"example.com"}))

    def test_urls_ports_paths_and_ip_literals_are_rejected(self):
        for target in ("https://example.com", "example.com:443", "example.com/path", "*.example.com", "192.0.2.10"):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    normalize_domain(target)

    def test_idna_hostname_is_normalized(self):
        self.assertEqual(normalize_domain("BÜCHER.example"), "xn--bcher-kva.example")

    def test_explicit_acknowledgement_is_required(self):
        self.assertEqual(load_authorized_scope({"BUGCRUSHER_AUTHORIZED_SCOPE": "example.com"}), frozenset())
        env = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.com",
            "BUGCRUSHER_SCOPE_ACK": ACKNOWLEDGEMENT,
        }
        self.assertEqual(load_authorized_scope(env), frozenset({"example.com"}))

    def test_require_scope_fails_closed(self):
        with self.assertRaises(PermissionError):
            require_authorized_target("example.com", {})
        env = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.com",
            "BUGCRUSHER_SCOPE_ACK": ACKNOWLEDGEMENT,
        }
        self.assertEqual(require_authorized_target("api.example.com", env), "api.example.com")
        with self.assertRaises(PermissionError):
            require_authorized_target("attacker.test", env)

    def test_authorized_urls_require_https_and_in_scope_dns_host(self):
        env = {
            "BUGCRUSHER_AUTHORIZED_SCOPE": "example.com",
            "BUGCRUSHER_SCOPE_ACK": ACKNOWLEDGEMENT,
        }
        self.assertEqual(
            require_authorized_url("https://API.example.com/graphql", env),
            "https://api.example.com/graphql",
        )
        self.assertEqual(
            require_authorized_url("http://example.com:80/path", env),
            "http://example.com:80/path",
        )
        for url in (
            "https://example.com:8443/",
            "https://example.com:/",
            "https://@example.com/",
            "https://192.0.2.10/",
            "ftp://example.com/",
            "https://user:pass@example.com/",
            "https://example.com/#fragment",
            "https://example.com.attacker.test/",
            "https://example.com/\tadmin",
            "https://example.com/\nadmin",
            "https://example.com\\@attacker.test/",
        ):
            with self.subTest(url=url):
                with self.assertRaises((ValueError, PermissionError)):
                    require_authorized_url(url, env)

    def test_network_scope_requires_separate_narrow_cidr_allowlist(self):
        env = {
            "BUGCRUSHER_AUTHORIZED_CIDRS": "192.0.2.0/24",
            "BUGCRUSHER_CIDR_ACK": NETWORK_ACKNOWLEDGEMENT,
        }
        self.assertEqual(require_authorized_network("192.0.2.10", env), "192.0.2.10/32")
        self.assertEqual(require_authorized_network("192.0.2.0/24", env), "192.0.2.0/24")
        with self.assertRaises(PermissionError):
            require_authorized_network("198.51.100.10", env)
        with self.assertRaises(ValueError):
            require_authorized_network("192.0.0.0/16", env)
        with self.assertRaises(PermissionError):
            require_authorized_network("192.0.2.10", {"BUGCRUSHER_AUTHORIZED_CIDRS": "192.0.2.0/24"})

    def test_intrusive_tests_require_separate_explicit_acknowledgement(self):
        with self.assertRaises(PermissionError):
            require_intrusive_tests({})
        require_intrusive_tests({
            "BUGCRUSHER_ENABLE_INTRUSIVE_TESTS": "true",
            "BUGCRUSHER_INTRUSIVE_TEST_ACK": INTRUSIVE_ACKNOWLEDGEMENT,
        })

    def test_browser_credential_extraction_requires_separate_acknowledgement(self):
        with self.assertRaises(PermissionError):
            require_browser_credential_tests({})
        require_browser_credential_tests({
            "BUGCRUSHER_ENABLE_BROWSER_CREDENTIAL_TESTS": "true",
            "BUGCRUSHER_BROWSER_CREDENTIAL_ACK": BROWSER_ACKNOWLEDGEMENT,
        })

    def test_physical_security_workflows_require_separate_approval(self):
        with self.assertRaises(PermissionError):
            require_physical_tests({})
        require_physical_tests({
            "BUGCRUSHER_ENABLE_PHYSICAL_TESTS": "true",
            "BUGCRUSHER_PHYSICAL_TEST_ACK": PHYSICAL_ACKNOWLEDGEMENT,
        })

    def test_domain_normalization_rejects_multiple_trailing_root_dots(self):
        for target in ("example.com..", "example.com..."):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    normalize_domain(target)

    def test_domain_normalization_accepts_one_trailing_root_dot(self):
        self.assertEqual(normalize_domain("Example.COM."), "example.com")

    def test_unicode_idna_dot_separator_is_canonicalized(self):
        self.assertEqual(normalize_domain("example。com"), "example.com")


if __name__ == "__main__":
    unittest.main()
