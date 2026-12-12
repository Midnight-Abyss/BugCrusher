import unittest

from scope_guard import (
    ACKNOWLEDGEMENT,
    is_authorized_target,
    load_authorized_scope,
    normalize_domain,
    require_authorized_target,
)


class ScopeGuardTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
