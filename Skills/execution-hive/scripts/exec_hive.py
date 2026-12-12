#!/usr/bin/env python3
"""
BugCrusher - Execution Hive v5
Real tools: nmap, nuclei, dalfox, sqlmap, ffuf
"""
import subprocess
import json
import sys
import os
import ipaddress
import socket
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))
from scope_guard import (
    require_authorized_target,
    require_authorized_url,
    require_authorized_network,
    require_intrusive_tests,
)


def authorized_url(target):
    try:
        return require_authorized_url(target)
    except ValueError:
        return f"https://{require_authorized_target(target)}/"


def authorized_host(target):
    try:
        return urlsplit(require_authorized_url(target)).hostname
    except ValueError:
        return require_authorized_target(target)

def resolve_authorized_network_addresses(host):
    """Resolve once, validate every address against the separate CIDR allowlist."""
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PermissionError(f"Unable to resolve authorized target {host}.") from exc

    addresses = set()
    for record in records:
        try:
            address = ipaddress.ip_address(record[4][0])
        except (ValueError, IndexError, TypeError) as exc:
            raise PermissionError("DNS returned an invalid network address.") from exc
        if getattr(address, "scope_id", None):
            raise PermissionError("Scoped IPv6 addresses are not accepted for network scans.")
        addresses.add(address)

    if not addresses:
        raise PermissionError("Authorized target did not resolve to an address.")
    if len(addresses) > 8:
        raise PermissionError("Target resolved to more than 8 addresses; narrow the authorized target.")

    # Reject the entire target if any DNS answer falls outside the approved CIDRs.
    normalized = sorted(addresses, key=lambda item: (item.version, int(item)))
    for address in normalized:
        require_authorized_network(str(address))
    return normalized


TOOLS = {
    "nmap": "/usr/bin/nmap",
    "nuclei": "/usr/local/bin/nuclei",
    "dalfox": "/usr/local/bin/dalfox",
    "sqlmap": "/usr/bin/sqlmap",
    "ffuf": "/usr/local/bin/ffuf"
}

class ExecutionHive:
    def __init__(self):
        self.results = {"nmap": [], "nuclei": [], "dalfox": [], "sqlmap": [], "ffuf": [], "findings": []}
        self._check_tools()
    
    def _check_tools(self):
        missing = [k for k, v in TOOLS.items() if not os.path.exists(v)]
        if missing:
            print(f"[!] Missing tools: {missing}")
        print(f"[*] Execution Hive v5 ready")
    
    def run_nmap(self, target, mode="full"):
        require_intrusive_tests()
        host = authorized_host(target)
        addresses = resolve_authorized_network_addresses(host)
        args = ["-sV", "-sC", "-O"] if mode == "full" else ["-T4", "-F"]
        output = []

        for address in addresses:
            print(f"[*] Nmap scanning approved address {address}...")
            command = [TOOLS["nmap"], "-oX", "-"]
            if address.version == 6:
                command.append("-6")
            command.extend(args)
            command.append(str(address))
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=600
            )
            output.extend(result.stdout.splitlines())

        self.results["nmap"] = output
        print(f"[*] Nmap done: {len(output)} lines across {len(addresses)} approved address(es)")
        return self.results["nmap"]

    def run_nuclei(self, target):
        require_intrusive_tests()
        target = authorized_url(target)
        print(f"[*] Nuclei scanning {target}...")
        out_file = f"/tmp/nuclei_{datetime.now().strftime('%s')}.jsonl"
        r = subprocess.run([TOOLS["nuclei"], "-u", target, "-jsonl", "-silent", "-je", out_file, "-rate-limit", "10", "-timeout", "5", "-retries", "1", "-disable-redirects"], capture_output=True, text=True, timeout=300)
        findings = []
        try:
            with open(out_file) as f:
                for line in f:
                    try:
                        j = json.loads(line)
                        findings.append(j)
                        sev = j.get("info", {}).get("severity", "")
                        if sev in ["critical", "high"]:
                            self.results["findings"].append({"type": "nuclei", "name": j["info"]["name"], "severity": sev, "url": j.get("host", target)})
                    except:
                        pass
        except Exception as e:
            print(f"[!] Nuclei parse error: {e}")
        self.results["nuclei"] = findings
        os.unlink(out_file)
        return findings
    
    def run_dalfox(self, target):
        require_intrusive_tests()
        target = authorized_url(target)
        print(f"[*] Dalfox XSS scanning {target}...")
        out_file = f"/tmp/dalfox_{datetime.now().strftime('%s')}.json"
        r = subprocess.run([TOOLS["dalfox"], "url", target, "-o", out_file, "--worker", "5", "--timeout", "10"], capture_output=True, text=True, timeout=300)
        findings = []
        try:
            with open(out_file) as f:
                for line in f:
                    try:
                        j = json.loads(line)
                        findings.append(j)
                        if j.get("type") == "found":
                            self.results["findings"].append({"type": "XSS", "severity": "high", "url": j.get("url", target)})
                    except:
                        pass
        except Exception as e:
            print(f"[!] Dalfox parse error: {e}")
        self.results["dalfox"] = findings
        return findings
    
    def run_sqlmap(self, target):
        target = authorized_url(target)
        require_intrusive_tests()
        print(f"[*] Sqlmap testing {target}...")
        r = subprocess.run([TOOLS["sqlmap"], "-u", target, "--batch", "--level=1", "--risk=1"], capture_output=True, text=True, timeout=600)
        if "vulnerable" in r.stdout.lower() or "is likely vulnerable" in r.stdout.lower():
            self.results["findings"].append({"type": "SQLi", "severity": "critical", "url": target})
        self.results["sqlmap"] = r.stdout.split("\n")
        return self.results["sqlmap"]
    
    def run_ffuf(self, target):
        require_intrusive_tests()
        target = authorized_url(target).rstrip("/")
        print(f"[*] Ffuf fuzzing {target}...")
        wordlists = ["/usr/share/wordlists/dirb/common.txt", "/usr/share/wordlists/rockyou.txt"]
        wl = next((w for w in wordlists if os.path.exists(w)), "/usr/share/wordlists/rockyou.txt")
        out_file = f"/tmp/ffuf_{datetime.now().strftime('%s')}.json"
        r = subprocess.run([TOOLS["ffuf"], "-u", f"{target}/FUZZ", "-w", wl, "-mc", "200,204,301,302,307,401,403", "-t", "10", "-jsonl", "-o", out_file], capture_output=True, text=True, timeout=300)
        results = []
        try:
            with open(out_file) as f:
                for line in f:
                    try:
                        j = json.loads(line)
                        if "results" in j:
                            for res in j["results"]:
                                results.append({"url": res.get("url", ""), "status": res.get("status", 0)})
                    except:
                        pass
        except Exception as e:
            print(f"[!] Ffuf parse error: {e}")
        self.results["ffuf"] = results
        return results
    
    def full_scan(self, target):
        target_url = authorized_url(target)
        target_host = urlsplit(target_url).hostname
        print(f"\n{'='*50}\nEXECUTION HIVE v5 - {target_url}\n{'='*50}")
        self.run_nmap(target_host)
        self.run_nuclei(target_url)
        self.run_dalfox(target_url)
        self.run_ffuf(target_url)
        print(f"\n[*] Total findings: {len(self.results['findings'])}")
        for f in self.results["findings"]:
            print(f"  [{f['severity'].upper()}] {f['type']} @ {f.get('url', target)}")
        return self.results

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python exec_hive.py <target>")
        sys.exit(1)
    hive = ExecutionHive()
    hive.full_scan(sys.argv[1])