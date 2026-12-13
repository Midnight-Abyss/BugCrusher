import importlib.util
from pathlib import Path
import unittest


MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "Skills"
    / "cloud-strike"
    / "scripts"
    / "cloud_enum.py"
)
SPEC = importlib.util.spec_from_file_location("cloud_enum", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class CloudStrikePlaceholderTests(unittest.TestCase):
    def test_module_imports_without_cloud_sdk_or_network_dependencies(self):
        self.assertTrue(hasattr(MODULE, "CloudStrike"))

    def test_capability_report_never_claims_cloud_enumeration_is_available(self):
        report = MODULE.CloudStrike.capability_report()
        self.assertFalse(report["available"])
        self.assertFalse(report["network_enabled"])
        self.assertFalse(report["credential_discovery_enabled"])
        self.assertEqual(report["supported_providers"], ["aws", "azure", "gcp"])

    def test_supported_provider_fails_closed_as_unimplemented(self):
        for provider in ("aws", "gcp", "azure"):
            with self.subTest(provider=provider):
                with self.assertRaisesRegex(
                    NotImplementedError, "not implemented"
                ):
                    MODULE.CloudStrike(provider=provider)

    def test_unknown_provider_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "provider must be"):
            MODULE.CloudStrike(provider="unknown")


    def test_cloud_placeholder_has_no_network_or_credential_capability_surface(self):
        import ast

        source = MODULE_PATH.read_text()
        tree = ast.parse(source)
        forbidden_imports = {
            "boto3", "botocore", "google", "azure", "requests", "httpx",
            "urllib", "socket", "subprocess",
        }
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & forbidden_imports)
        self.assertNotIn("getenv", {node.attr for node in ast.walk(tree)
                                   if isinstance(node, ast.Attribute)})


if __name__ == "__main__":
    unittest.main()
