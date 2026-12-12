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


if __name__ == "__main__":
    unittest.main()
