import importlib.util
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "Skills/auto-submit/scripts/auto_submit.py"


class SubmissionDraftTests(unittest.TestCase):
    def test_prepare_only_creates_local_draft_and_never_claims_submission(self):
        spec = importlib.util.spec_from_file_location("bugcrusher_auto_submit_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        bot = module.AutoSubmitBot()
        output = io.StringIO()
        with redirect_stdout(output):
            draft = bot.submit("hackerone", "authorized-program", {"title": "Example finding"})
        self.assertEqual(draft["status"], "draft")
        self.assertFalse(draft["submitted"])
        self.assertIn("no external submission was sent", output.getvalue())
        self.assertTrue(draft["timestamp"].endswith("+00:00"))

    def _bot(self):
        spec = importlib.util.spec_from_file_location("bugcrusher_auto_submit_validation_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.AutoSubmitBot()

    def test_rejects_unsafe_program_identifiers(self):
        bot = self._bot()
        for program in ("", "../scope", "name with spaces", "x" * 129):
            with self.subTest(program=program), self.assertRaises(ValueError):
                bot.submit("hackerone", program, {"title": "Finding"})

    def test_rejects_unbounded_or_non_text_report_fields(self):
        bot = self._bot()
        invalid_findings = [
            {"title": "x" * 201},
            {"severity": "s" * 33},
            {"description": "d" * 20001},
            {"poc": "p" * 20001},
            {"description": 123},
            {"title": "bad\\x00title"},
            {"unexpected": "x"} | {f"field_{i}": "x" for i in range(32)},
        ]
        for finding in invalid_findings:
            with self.subTest(finding_keys=list(finding)), self.assertRaises(ValueError):
                bot.submit("hackerone", "authorized-program", finding)

    def test_rejects_unsupported_platform_and_never_stores_invalid_draft(self):
        bot = self._bot()
        with self.assertRaises(ValueError):
            bot.submit("unknown", "authorized-program", {"title": "Finding"})
        self.assertEqual(bot.submissions, [])


if __name__ == "__main__":
    unittest.main()
