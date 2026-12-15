import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load_engine(name, relative_path):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {relative_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(os.name == "nt", "Native Windows process semantics only")
class WindowsSubprocessGuardTests(unittest.TestCase):
    def test_both_engines_bound_real_stdout_and_stderr_capture(self):
        command = [
            sys.executable, "-c",
            "import sys; sys.stdout.write('o' * (2 * 1024 * 1024)); "
            "sys.stderr.write('e' * (2 * 1024 * 1024))",
        ]
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path):
                module = load_engine(f"windows_capture_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                with patch.dict(os.environ, {}, clear=True):
                    result = hunter._safe_subprocess(command, timeout=10, capture=True)
                self.assertIsNone(result)

    def test_both_engines_return_normal_bounded_output(self):
        command = [sys.executable, "-c", "import sys; sys.stdout.write('ok'); sys.stderr.write('warn')"]
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path):
                module = load_engine(f"windows_normal_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                with patch.dict(os.environ, {}, clear=True):
                    result = hunter._safe_subprocess(command, timeout=10, capture=True)
                self.assertIsNotNone(result)
                self.assertEqual(result.stdout, b"ok")
                self.assertEqual(result.stderr, b"warn")

    def test_both_engines_terminate_on_timeout(self):
        command = [sys.executable, "-c", "import time; time.sleep(5)"]
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path):
                module = load_engine(f"windows_timeout_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                with patch.dict(os.environ, {}, clear=True):
                    result = hunter._safe_subprocess(command, timeout=0.1, capture=True)
                self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
