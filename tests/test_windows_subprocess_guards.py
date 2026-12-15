import importlib.util
import os
import sys
import tempfile
import time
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

    def test_both_engines_kill_descendants_after_parent_exits(self):
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "survived.txt"
                child = (
                    "import pathlib, time; time.sleep(3.0); "
                    f"pathlib.Path({str(marker)!r}).write_text('survived')"
                )
                parent = (
                    "import subprocess, sys, time; "
                    "subprocess.Popen([sys.executable, '-c', sys.argv[1]]); "
                    "time.sleep(0.3)"
                )
                module = load_engine(f"windows_tree_exit_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                with patch.dict(os.environ, {}, clear=True):
                    result = hunter._safe_subprocess(
                        [sys.executable, "-c", parent, child], timeout=5, capture=True
                    )
                self.assertIsNotNone(result)
                time.sleep(3.3)
                self.assertFalse(marker.exists(), "grandchild survived parent completion")

    def test_both_engines_kill_descendants_on_timeout(self):
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "survived.txt"
                child = (
                    "import pathlib, time; time.sleep(1.0); "
                    f"pathlib.Path({str(marker)!r}).write_text('survived')"
                )
                parent = (
                    "import subprocess, sys, time; "
                    "subprocess.Popen([sys.executable, '-c', sys.argv[1]]); "
                    "time.sleep(10)"
                )
                module = load_engine(f"windows_tree_timeout_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                with patch.dict(os.environ, {}, clear=True):
                    result = hunter._safe_subprocess(
                        [sys.executable, "-c", parent, child], timeout=0.5, capture=True
                    )
                self.assertIsNone(result)
                time.sleep(3.3)
                self.assertFalse(marker.exists(), "grandchild survived timeout termination")

    def test_both_engines_terminate_on_timeout(self):
        command = [sys.executable, "-c", "import time; time.sleep(5)"]
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path):
                module = load_engine(f"windows_timeout_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                with patch.dict(os.environ, {}, clear=True):
                    result = hunter._safe_subprocess(command, timeout=0.1, capture=True)
                self.assertIsNone(result)




    def test_both_engines_assign_suspended_process_before_resuming(self):
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "started.txt"
                command = [
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; Path({str(marker)!r}).write_text('started')",
                ]
                module = load_engine(f"windows_suspended_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                original_assign = module._assign_windows_job
                original_resume = module._resume_windows_initial_thread
                calls = []

                def assign_before_resume(process, job):
                    self.assertFalse(marker.exists(), "child ran before Job Object assignment")
                    original_assign(process, job)
                    calls.append("assigned")

                def resume_after_assignment(process):
                    self.assertFalse(marker.exists(), "child ran before initial-thread resume")
                    calls.append("resume")
                    original_resume(process)

                with patch.dict(os.environ, {}):
                    with patch.object(module, "_assign_windows_job", side_effect=assign_before_resume):
                        with patch.object(module, "_resume_windows_initial_thread", side_effect=resume_after_assignment):
                            result = hunter._safe_subprocess(command, timeout=5, capture=True)

                self.assertIsNotNone(result)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(calls, ["assigned", "resume"])
                self.assertTrue(marker.exists())


    def test_both_engines_fail_closed_when_host_rejects_job_assignment(self):
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "must_not_run.txt"
                command = [
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; Path({str(marker)!r}).write_text('started')",
                ]
                module = load_engine(f"windows_job_reject_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                real_kernel32 = module._windows_kernel32()

                class RejectingKernel32:
                    def AssignProcessToJobObject(self, _job, _process):
                        return False

                with patch.dict(os.environ, {}):
                    with patch.object(
                        module, "_windows_kernel32",
                        side_effect=[real_kernel32, RejectingKernel32(), real_kernel32],
                    ):
                        result = hunter._safe_subprocess(command, timeout=5, capture=True)

                self.assertIsNone(result)
                time.sleep(0.1)
                self.assertFalse(marker.exists(), "child executed despite Job Object assignment failure")


    def test_both_engines_fail_closed_when_initial_thread_resume_fails(self):
        for index, relative_path in enumerate(("hunt_engine.py", "hunt_engine_v4.py")):
            with self.subTest(engine=relative_path), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "must_not_run.txt"
                command = [
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; Path({str(marker)!r}).write_text('started')",
                ]
                module = load_engine(f"windows_resume_reject_engine_{index}", relative_path)
                hunter = object.__new__(module.BugCrusher)
                assigned = []

                def record_assignment(process, job):
                    module._assign_windows_job_original(process, job)
                    assigned.append(True)

                original_assign = module._assign_windows_job
                with patch.dict(os.environ, {}):
                    with patch.object(module, "_assign_windows_job", side_effect=original_assign):
                        with patch.object(
                            module,
                            "_resume_windows_initial_thread",
                            side_effect=OSError("simulated ResumeThread failure"),
                        ):
                            result = hunter._safe_subprocess(command, timeout=5, capture=True)

                self.assertIsNone(result)
                time.sleep(0.1)
                self.assertFalse(marker.exists(), "child executed after initial-thread resume failure")


if __name__ == "__main__":
    unittest.main()
