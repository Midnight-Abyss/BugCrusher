#!/usr/bin/env python3
"""Prepare local vulnerability-report drafts.

No API requests are made and no report is submitted to a bounty platform.
External submission integrations require a separate reviewed implementation.
"""
import json
import sys
from datetime import datetime


class AutoSubmitBot:
    def __init__(self):
        self.submissions = []

    def _prepare(self, platform, program, finding):
        if not isinstance(finding, dict):
            raise ValueError("Finding must be a JSON object.")
        submission = {
            "platform": platform,
            "program": program,
            "title": str(finding.get("title", "Untitled finding"))[:200],
            "severity": str(finding.get("severity", "unrated")),
            "description": str(finding.get("description", "")),
            "poc": str(finding.get("poc", "")),
            "timestamp": datetime.now().isoformat(),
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
        print("Usage: python auto_submit.py <platform> <program> <finding.json>")
        print("       python auto_submit.py --status")
        print("\nThis command prepares a local draft only; it does not submit reports.")
        sys.exit(2)
