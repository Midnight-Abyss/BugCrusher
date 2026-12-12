#!/usr/bin/env python3
"""Authorized physical-security assessment checklist generator.

This module does not emit HID payloads, shell commands, lock-bypass methods or
instructions for covert entry. It provides non-destructive assessment checks.
"""
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))
from scope_guard import require_physical_tests

CHECKLISTS = {
    "uart": [
        "Confirm written authorization and device ownership.",
        "Identify candidate test pads using the vendor service documentation.",
        "Measure reference voltage before attaching any interface.",
        "Use an isolated, current-limited adapter and a read-only console workflow.",
        "Do not send commands or alter boot configuration without a separately approved test plan.",
        "Record device identifiers, observations and evidence timestamps."
    ],
    "jtag": [
        "Confirm the target is an approved lab device and record its serial number.",
        "Use vendor documentation to identify debug interfaces.",
        "Check whether debug access is disabled or protected by the intended lifecycle policy.",
        "Use a vendor-approved debugger in read-only mode.",
        "Do not dump production secrets, alter fuses or write firmware during this checklist."
    ],
    "badusb": [
        "Confirm the endpoint and USB-control policy are in scope.",
        "Use a benign HID test fixture that performs no shell execution or data collection.",
        "Verify device-control alerts, endpoint policy and user-visible prompts.",
        "Capture policy decisions and detection telemetry.",
        "Remove the test device and verify endpoint recovery."
    ],
    "lock": [
        "Confirm written authorization from the physical asset owner.",
        "Review access-control design, key custody and maintenance records.",
        "Use manufacturer-approved inspection fixtures and non-destructive methods.",
        "Record control gaps without attempting covert entry or bypass.",
        "Escalate any safety-critical defect to the facility owner."
    ]
}


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "help"
    if action not in CHECKLISTS:
        print("Usage: physical_ops.py <uart|jtag|badusb|lock>")
        return 1

    try:
        require_physical_tests()
    except PermissionError as exc:
        print("[BLOCKED]", exc)
        return 2

    print(f"=== AUTHORIZED {action.upper()} ASSESSMENT CHECKLIST ===")
    for index, item in enumerate(CHECKLISTS[action], 1):
        print(f"{index}. {item}")
    print("\nChecklist only: no device commands or physical actions were executed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
