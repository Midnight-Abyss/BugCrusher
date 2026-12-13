#!/usr/bin/env python3
"""Prepare bounded local vulnerability-report drafts.

No API requests are made and no report is submitted to a bounty platform.
External submission integrations require a separate reviewed implementation.
"""
import json
import re
import sys
from datetime import datetime, timezone


_PROGRAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ALLOWED_PLATFORMS = frozenset({"hackerone", "bugcrowd", "openbb"})


def _bounded_text(value, field, maximum, *, required=False, allow_newlines=False):
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    if required and not value.strip():
        raise ValueError(f"{field} is required")
    if len(value) > maximum:
        raise ValueError(f"{field} exceeds the {maximum}-character limit")
    allowed = {"\t", "\n", "\r"} if allow_newlines else set()
    if any(ord(char) < 32 and char not in allowed or ord(char) == 127 for char in value):
        raise ValueError(f"{field} contains control characters")
    return value


class AutoSubmitBot:
    def __init__(self):
        self.submissions = []

    def _prepare(self, platform, program, finding):
        if platform not in _ALLOWED_PLATFORMS:
            raise ValueError("Unsupported submission platform")
        if not isinstance(program, str) or not _PROGRAM_RE.fullmatch(program):
            raise ValueError("Program identifier must be 1-128 safe characters")
        if not isinstance(finding, dict):
            raise ValueError("Finding must be a JSON object.")
        if len(finding) > 32:
            raise ValueError("Finding contains too many fields")

        title = _bounded_text(finding.get("title", "Untitled finding"), "title", 200, required=True)
        severity = _bounded_text(finding.get("severity", "unrated"), "severity", 32, required=True)
        description = _bounded_text(finding.get("description", ""), "description", 20000, allow_newlines=True)
        poc = _bounded_text(finding.get("poc", ""), "poc", 20000, allow_newlines=True)

        submission = {
            "platform": platform,
            "program": program,
            "title": title,
            "severity": severity,
            "description": description,
            "poc": poc,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "draft",
            "submitted": False
        }
        self.submissions.append(submission)
        print(f"[+] Local {platform} draft prepared for {program}; no external submission was sent.")
        return submission

    def submit_hackerone(self, program_handle, finding):
        return self._prepare("hackerone", program_handle, finding)

    def submit_bugcrowd(self, program_name, finding):
        return self._prepare("bugcrowd", program_name, finding)

    def submit_openbb(self, target, finding):
        return self._prepare("openbb", target, finding)

    def submit(self, platform, program, finding):
        handlers = {
            "hackerone": self.submit_hackerone,
            "bugcrowd": self.submit_bugcrowd,
            "openbb": self.submit_openbb
        }
        handler = handlers.get(platform)
        if handler is None:
            raise ValueError(f"Unknown platform: {platform}")
        return handler(program, finding)

    def list_submissions(self):
        print(f"\n[*] Local drafts in this process: {len(self.submissions)}")
        for draft in self.submissions:
            print(f"  [DRAFT] {draft['title']} @ {draft['program']} (submitted=False)")


if __name__ == "__main__":
    bot = AutoSubmitBot()
    if len(sys.argv) > 1 and sys.argv[1] == "--status":
        bot.list_submissions()
    elif len(sys.argv) == 4:
        platform, program, finding_path = sys.argv[1:]
        with open(finding_path, encoding="utf-8") as finding_file:
            finding = json.load(finding_file)
        draft = bot.submit(platform, program, finding)
        print(json.dumps(draft, indent=2))
    else:
        print("Usage: python auto_submit.py <platform> <program> <finding.json> | --status")
