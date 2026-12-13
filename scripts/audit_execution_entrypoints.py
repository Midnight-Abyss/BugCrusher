"""Static inventory of potentially active network/process entrypoints.

This is an audit aid, not proof that every call is correctly authorized. Review
each finding and trace its call graph to the scope and intrusive-approval gates.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".tox"}
NETWORK_MODULES = {
    "requests", "httpx", "urllib", "urllib3", "socket", "aiohttp",
    "websocket", "scapy", "nmap",
}
PROCESS_MODULES = {"subprocess", "pty", "pexpect"}
NETWORK_CALLS = {
    "urlopen", "request", "get", "post", "put", "patch", "delete",
    "connect", "create_connection", "send", "sendall",
}
PROCESS_CALLS = {"run", "Popen", "call", "check_call", "check_output", "system"}


class EntrypointVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: list[dict[str, object]] = []
        self.aliases: dict[str, str] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".", 1)[0]
            if root in NETWORK_MODULES | PROCESS_MODULES:
                self.aliases[alias.asname or root] = root
                self.findings.append({
                    "line": node.lineno,
                    "kind": "network-import" if root in NETWORK_MODULES else "process-import",
                    "symbol": alias.name,
                })
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        root = (node.module or "").split(".", 1)[0]
        if root in NETWORK_MODULES | PROCESS_MODULES:
            for alias in node.names:
                self.aliases[alias.asname or alias.name] = root
            self.findings.append({
                "line": node.lineno,
                "kind": "network-import" if root in NETWORK_MODULES else "process-import",
                "symbol": node.module,
            })
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        function = node.func
        if isinstance(function, ast.Attribute):
            owner = function.value
            owner_name = owner.id if isinstance(owner, ast.Name) else None
            root = self.aliases.get(owner_name or "")
            if root in NETWORK_MODULES and function.attr in NETWORK_CALLS:
                self.findings.append({
                    "line": node.lineno, "kind": "network-call",
                    "symbol": f"{root}.{function.attr}",
                })
            if root in PROCESS_MODULES and function.attr in PROCESS_CALLS:
                self.findings.append({
                    "line": node.lineno, "kind": "process-call",
                    "symbol": f"{root}.{function.attr}",
                })
        elif isinstance(function, ast.Name):
            root = self.aliases.get(function.id)
            if root in NETWORK_MODULES:
                self.findings.append({
                    "line": node.lineno, "kind": "network-call",
                    "symbol": function.id,
                })
            elif root in PROCESS_MODULES and function.id in PROCESS_CALLS:
                self.findings.append({
                    "line": node.lineno, "kind": "process-call",
                    "symbol": function.id,
                })
        self.generic_visit(node)


def audit_tree(root: str | Path) -> list[dict[str, object]]:
    base = Path(root).resolve(strict=True)
    if not base.is_dir():
        raise ValueError("audit root must be a directory")
    results: list[dict[str, object]] = []
    for path in sorted(base.rglob("*.py")):
        if any(part in SKIP_DIRS for part in path.relative_to(base).parts):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as exc:
            results.append({
                "path": path.relative_to(base).as_posix(),
                "line": 1,
                "kind": "audit-error",
                "symbol": type(exc).__name__,
            })
            continue
        visitor = EntrypointVisitor()
        visitor.visit(tree)
        for finding in visitor.findings:
            results.append({"path": path.relative_to(base).as_posix(), **finding})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()
    findings = audit_tree(args.root)
    if args.json:
        print(json.dumps({"review_required": True, "findings": findings}, indent=2))
    else:
        print(f"Potential entrypoint references: {len(findings)}")
        for item in findings:
            print(f"{item['path']}:{item['line']} [{item['kind']}] {item['symbol']}")
        print("Static inventory only: manually verify authorization, call paths and runtime behavior.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
