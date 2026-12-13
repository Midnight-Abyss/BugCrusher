import json
from pathlib import Path

from scripts.audit_execution_entrypoints import audit_tree, main


def test_audit_finds_network_and_process_entrypoints(tmp_path):
    (tmp_path / "sample.py").write_text(
        "import requests as http\n"
        "import subprocess as proc\n"
        "def run(url):\n"
        "    http.get(url)\n"
        "    proc.run(['echo', 'ok'])\n",
        encoding="utf-8",
    )
    findings = audit_tree(tmp_path)
    assert {item["kind"] for item in findings} >= {
        "network-import", "process-import", "network-call", "process-call"
    }


def test_audit_skips_generated_and_virtual_environment_trees(tmp_path):
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "generated.py").write_text(
        "import subprocess\nsubprocess.run(['true'])", encoding="utf-8"
    )
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "ignored.py").write_text("import socket", encoding="utf-8")
    assert audit_tree(tmp_path) == []


def test_audit_reports_syntax_errors_without_crashing(tmp_path):
    (tmp_path / "broken.py").write_text("def broken(:", encoding="utf-8")
    findings = audit_tree(tmp_path)
    assert findings == [{
        "path": "broken.py", "line": 1, "kind": "audit-error", "symbol": "SyntaxError"
    }]
