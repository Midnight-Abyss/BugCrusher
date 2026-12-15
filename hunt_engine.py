#!/usr/bin/env python3
"""
BugCrusher — Hunt Execution Engine v4
Autonomous offensive security hunt execution.
Fixed: No shell=True, no bare except, all domains covered.
"""

import subprocess
import math
import sys
import json
import sqlite3
import os
import signal
import time
import hashlib
import shutil
import threading
from datetime import datetime
from pathlib import Path
from scope_guard import require_authorized_target, require_authorized_url, require_intrusive_tests, require_execution_enabled

ROOT_DIR = Path(os.environ.get("BUGCRUSHER_ROOT", Path(__file__).resolve().parent)).expanduser()
DATA_DIR = Path(os.environ.get("BUGCRUSHER_DATA_DIR", str(ROOT_DIR / "data"))).expanduser()
TARGETS_FILE = str(ROOT_DIR / "targets.md")
VECTOR_DB = str(DATA_DIR / "vector_db.sqlite")
REPORTS_DIR = str(DATA_DIR / "hunt_reports")
WORKSPACE = str(DATA_DIR / "workspace")

# Tool paths
TOOLS = {
    "nmap": "/usr/bin/nmap",
    " nuclei": "/usr/local/bin/nuclei",
    "dalfox": "/usr/local/bin/dalfox",
    "sqlmap": "/usr/bin/sqlmap",
    "ffuf": "/usr/local/bin/ffuf",
    "python3": "/usr/local/bin/python3",
}


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _CREATE_SUSPENDED = 0x00000004

    class _THREADENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        ]

    _TH32CS_SNAPTHREAD = 0x00000004
    _THREAD_SUSPEND_RESUME = 0x0002
    _RESUME_THREAD_FAILED = 0xFFFFFFFF

    def _resume_windows_initial_thread(process):
        """Resume the sole suspended initial thread after Job Object assignment."""
        kernel32 = _windows_kernel32()
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        kernel32.Thread32First.restype = wintypes.BOOL
        kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        kernel32.Thread32Next.restype = wintypes.BOOL
        kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenThread.restype = wintypes.HANDLE
        kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
        kernel32.ResumeThread.restype = wintypes.DWORD

        snapshot = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
        invalid_handle = ctypes.c_void_p(-1).value
        if not snapshot or int(snapshot) == invalid_handle:
            raise ctypes.WinError(ctypes.get_last_error())
        thread_id = None
        try:
            entry = _THREADENTRY32()
            entry.dwSize = ctypes.sizeof(entry)
            found = kernel32.Thread32First(snapshot, ctypes.byref(entry))
            while found:
                if entry.th32OwnerProcessID == process.pid:
                    if thread_id is not None:
                        raise RuntimeError("Suspended child unexpectedly has multiple threads")
                    thread_id = entry.th32ThreadID
                found = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snapshot)

        if thread_id is None:
            raise RuntimeError("Unable to locate suspended child initial thread")
        thread = kernel32.OpenThread(_THREAD_SUSPEND_RESUME, False, thread_id)
        if not thread:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            previous_suspend_count = kernel32.ResumeThread(thread)
            if previous_suspend_count != 1:
                raise RuntimeError("Suspended child initial thread had an unexpected suspend count")
        finally:
            kernel32.CloseHandle(thread)

    def _windows_kernel32():
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        return kernel32

    def _create_windows_job():
        """Create a kill-on-close Job Object for subprocess tree containment."""
        kernel32 = _windows_kernel32()
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits), ctypes.sizeof(limits)
        ):
            error = ctypes.get_last_error()
            kernel32.CloseHandle(job)
            raise ctypes.WinError(error)
        return job

    def _assign_windows_job(process, job):
        kernel32 = _windows_kernel32()
        if not kernel32.AssignProcessToJobObject(job, wintypes.HANDLE(int(process._handle))):
            error = ctypes.get_last_error()
            try:
                process.kill()
                process.wait(timeout=2)
            except Exception:
                pass
            raise ctypes.WinError(error)
        process._bugcrusher_job_handle = job

    def _close_windows_job(process):
        job = getattr(process, "_bugcrusher_job_handle", None)
        if job:
            _windows_kernel32().CloseHandle(job)
            process._bugcrusher_job_handle = None
else:
    def _create_windows_job():
        return None

    def _assign_windows_job(process, job):
        return None

    def _resume_windows_initial_thread(process):
        return None

    def _close_windows_job(process):
        return None

class BugCrusher:
    def __init__(self):
        self.session_id = hashlib.sha256(str(time.time()).encode()).hexdigest()[:12]
        self.start_time = datetime.now()
        self.target = None
        self.recon_results = {"subdomains": [], "ips": [], "technologies": [], "endpoints": []}
        self.findings = []
        self.worm_status = "CLEAN"
        self.stats = {"recon_duration": 0, "scan_duration": 0, "vectors_tested": 0, "requests_sent": 0}
        
        os.makedirs(REPORTS_DIR, exist_ok=True)
        os.makedirs(WORKSPACE, exist_ok=True)
        
        print(f"[{self.session_id[:8]}] BugCrusher Hunt Engine v4 initialized")
        print(f"[{self.session_id[:8]}] Workspace: {WORKSPACE}")
    
    @staticmethod
    def _terminate_process_tree(process, grace_seconds=2, pipes_drained=False):
        """Terminate the complete child process group, escalating when needed."""
        # Windows Job Objects contain descendants that outlive the leader.
        if os.name == "nt" and getattr(process, "_bugcrusher_job_handle", None):
            job = process._bugcrusher_job_handle
            kernel32 = _windows_kernel32()
            if not kernel32.TerminateJobObject(job, 1):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                process.wait(timeout=grace_seconds)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=grace_seconds)
            finally:
                _close_windows_job(process)
            return
        try:
            if os.name == "nt":
                process.terminate()
            else:
                os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            process.terminate()

        try:
            if pipes_drained:
                process.wait(timeout=grace_seconds)
            else:
                process.communicate(timeout=grace_seconds)
            return
        except subprocess.TimeoutExpired:
            pass

        try:
            if os.name == "nt":
                process.kill()
            else:
                os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            process.kill()
        try:
            if pipes_drained:
                process.wait(timeout=grace_seconds)
            else:
                process.communicate(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            process.kill()

    def _safe_subprocess(self, args, timeout=30, capture=True):
        """Run without a shell; bound captured output and terminate process groups."""
        require_execution_enabled()
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or not math.isfinite(timeout)
            or timeout <= 0
            or timeout > 300
        ):
            raise ValueError("Subprocess timeout must be finite, positive and no greater than 300 seconds")
        if (
            not isinstance(args, (list, tuple))
            or not args
            or len(args) > 128
            or any(
                not isinstance(argument, str)
                or not argument
                or "\x00" in argument
                or len(argument) > 4096
                for argument in args
            )
        ):
            raise ValueError("Subprocess arguments must be a bounded sequence of non-empty strings")
        if not isinstance(capture, bool):
            raise ValueError("capture must be a boolean")

        max_output_bytes = 1024 * 1024
        windows_job = _create_windows_job() if os.name == "nt" else None
        try:
            process = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE if capture else None,
                stderr=subprocess.PIPE if capture else None,
                shell=False,
                close_fds=True,
                start_new_session=(os.name != "nt"),
                creationflags=(
                    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                    | _CREATE_SUSPENDED
                    if os.name == "nt" else 0
                ),
            )
            if windows_job is not None:
                _assign_windows_job(process, windows_job)
                windows_job = None
                try:
                    _resume_windows_initial_thread(process)
                except Exception:
                    # Closing the assigned kill-on-close job terminates the
                    # still-suspended process rather than leaving an orphan.
                    _close_windows_job(process)
                    process.wait(timeout=2)
                    raise
            deadline = time.monotonic() + timeout

            # Real Popen pipes are drained concurrently so neither stream can
            # deadlock the child. Fake process objects used by unit tests retain
            # the legacy communicate path.
            if capture and getattr(process, "stdout", None) is not None and getattr(process, "stderr", None) is not None:
                output = {"stdout": bytearray(), "stderr": bytearray()}
                overflow = threading.Event()

                def drain(name, pipe):
                    while True:
                        chunk = pipe.read(65536)
                        if not chunk:
                            return
                        remaining = max_output_bytes - len(output[name])
                        if len(chunk) > remaining:
                            overflow.set()
                            if remaining > 0:
                                output[name].extend(chunk[:remaining])
                        else:
                            output[name].extend(chunk)

                readers = [
                    threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
                    threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True),
                ]

                def close_pipes():
                    for pipe in (process.stdout, process.stderr):
                        try:
                            pipe.close()
                        except OSError:
                            pass

                for reader in readers:
                    reader.start()

                def stop_and_join_readers():
                    self._terminate_process_tree(process, pipes_drained=True)
                    for reader in readers:
                        reader.join(timeout=1)
                    if any(reader.is_alive() for reader in readers):
                        try:
                            if os.name == "nt":
                                process.kill()
                            else:
                                os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        except OSError:
                            process.kill()
                        for reader in readers:
                            reader.join(timeout=1)
                    close_pipes()

                while process.poll() is None:
                    try:
                        require_execution_enabled()
                    except PermissionError:
                        stop_and_join_readers()
                        raise
                    if overflow.is_set():
                        stop_and_join_readers()
                        raise ValueError("Subprocess output exceeded the 1 MiB per-stream limit")
                    if time.monotonic() >= deadline:
                        stop_and_join_readers()
                        raise subprocess.TimeoutExpired(args, timeout)
                    time.sleep(0.02)
                for reader in readers:
                    reader.join(timeout=1)
                if any(reader.is_alive() for reader in readers):
                    # The leader may have exited while a descendant retains a pipe.
                    self._terminate_process_tree(process, pipes_drained=True)
                    for reader in readers:
                        reader.join(timeout=1)
                if any(reader.is_alive() for reader in readers):
                    close_pipes()
                    raise RuntimeError("Subprocess output streams did not close")
                close_pipes()
                if overflow.is_set():
                    raise ValueError("Subprocess output exceeded the 1 MiB per-stream limit")
                result = subprocess.CompletedProcess(
                    args, process.returncode,
                    bytes(output["stdout"]), bytes(output["stderr"])
                )
                _close_windows_job(process)
                return result

            while True:
                try:
                    require_execution_enabled()
                except PermissionError:
                    self._terminate_process_tree(process)
                    raise
                if time.monotonic() >= deadline:
                    self._terminate_process_tree(process)
                    raise subprocess.TimeoutExpired(args, timeout)
                try:
                    stdout, stderr = process.communicate(timeout=max(0.01, min(0.2, deadline - time.monotonic())))
                    result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
                    _close_windows_job(process)
                    return result
                except subprocess.TimeoutExpired:
                    continue
        except PermissionError:
            if windows_job is not None:
                _windows_kernel32().CloseHandle(windows_job)
            raise
        except (ValueError, RuntimeError, subprocess.TimeoutExpired, subprocess.SubprocessError, OSError) as exc:
            if windows_job is not None:
                _windows_kernel32().CloseHandle(windows_job)
            print(f"[!] Subprocess error: {type(exc).__name__}")
            return None

    def load_targets(self):
        if not os.path.exists(TARGETS_FILE):
            print(f"[!] No targets.md found")
            return []
        
        with open(TARGETS_FILE, 'r') as f:
            content = f.read()
        
        targets = []
        for line in content.split('\n'):
            line = line.strip()
            if line.startswith('- ') and ('.com' in line or '.io' in line or '.ai' in line or '.co' in line or '.net' in line):
                target = line.replace('- ', '').replace('*', '').strip()
                targets.append(target)
        
        return targets
    
    def recon(self, target):
        target = require_authorized_target(target)
        require_intrusive_tests()
        print(f"\n[*] === RECON: {target} ===")
        t0 = time.time()
        self.recon_results = {"subdomains": [], "ips": [], "technologies": [], "endpoints": []}
        
        subs = self._enum_subdomains(target)
        self.recon_results["subdomains"] = subs
        
        if subs:
            ips = self._port_scan(subs[:50])
            self.recon_results["ips"] = ips
        
        if subs:
            tech = self._fingerprint(subs[:20])
            self.recon_results["technologies"] = tech
        
        if subs:
            endpoints = self._discover_endpoints(subs[:10])
            self.recon_results["endpoints"] = endpoints
        
        self.stats["recon_duration"] = round(time.time() - t0, 2)
        print(f"[*] Recon: {len(subs)} subs, {len(self.recon_results['ips'])} IPs, {len(self.recon_results['technologies'])} techs, {len(self.recon_results['endpoints'])} endpoints | {self.stats['recon_duration']}s")
        
        return self.recon_results
    
    def _enum_subdomains(self, target):
        target = require_authorized_target(target)
        subs = set()
        words = ["www", "api", "admin", "test", "dev", "staging", "app", "mail", "cdn", "static", "m", "shop", "blog", "cdn2", "portal", "secure"]
        
        for word in words:
            host = f"{word}.{target}"
            try:
                r = self._safe_subprocess(["ping", "-c1", "-W1", host], timeout=2)
                if r and r.returncode == 0:
                    subs.add(host)
            except Exception:
                pass
        
        return list(subs)
    
    def _port_scan(self, hosts):
        hosts = [require_authorized_target(host) for host in hosts]
        ips = []
        for host in hosts[:30]:
            try:
                r = self._safe_subprocess(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3", f"http://{host}"], timeout=5)
                if r and r.stdout:
                    code = r.stdout.decode().strip()
                    if code in ['200', '301', '302', '403']:
                        ips.append(host)
            except Exception:
                pass
        return ips
    
    def _fingerprint(self, hosts):
        hosts = [require_authorized_target(host) for host in hosts]
        techs = []
        # Check if whatweb exists
        whatweb = shutil.which("whatweb")
        if not whatweb:
            return techs
        
        for host in hosts[:20]:
            try:
                r = self._safe_subprocess([whatweb, "-a", "1", host], timeout=15)
                if r and r.stdout:
                    techs.append({"host": host, "tech": r.stdout.decode().strip()[:100]})
            except Exception:
                pass
        return techs
    
    def _discover_endpoints(self, hosts):
        hosts = [require_authorized_target(host) for host in hosts]
        endpoints = []
        paths = ["/admin", "/api", "/login", "/admin.php", "/api/v1", "/graphql", "/debug", "/status", "/robots.txt", "/.env", "/config", "/dashboard", "/wp-admin", "/wp-login.php"]
        
        for host in hosts[:10]:
            for path in paths:
                url = f"http://{host}{path}"
                try:
                    r = self._safe_subprocess(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", url], timeout=8)
                    if r and r.stdout:
                        code = r.stdout.decode().strip()
                        if code in ['200', '301', '302', '403']:
                            endpoints.append({"url": url, "code": code})
                except Exception:
                    pass
        
        return endpoints
    
    def scan(self, target):
        require_intrusive_tests()
        target = require_authorized_target(target)
        print(f"\n[*] === SCAN: {target} ===")
        t0 = time.time()
        
        self._nuclei_scan(target)
        self._payload_scan(target)
        self._basic_tests(target)
        
        self.stats["scan_duration"] = round(time.time() - t0, 2)
        print(f"[*] Scan: {len(self.findings)} findings | {self.stats['scan_duration']}s")
        
        return self.findings
    
    def _nuclei_scan(self, target):
        require_intrusive_tests()
        target = require_authorized_target(target)
        self.recon_results["subdomains"] = [require_authorized_target(host) for host in self.recon_results.get("subdomains", [])]
        nuclei_bin = shutil.which("nuclei")
        if not nuclei_bin:
            print("[!] Nuclei not found, skipping CVE scan")
            return
        
        try:
            subs_file = f"{WORKSPACE}/subs_{self.session_id}.txt"
            with open(subs_file, 'w') as f:
                f.write('\n'.join(self.recon_results.get('subdomains', [])[:100]))
            
            # Safe subprocess - no shell=True
            result = self._safe_subprocess([
                nuclei_bin, "-l", subs_file,
                "-t", "cve/",
                "-silent", "-no-color",
                "-o", f"{WORKSPACE}/nuclei_{self.session_id}.txt",
                "-rate-limit", "100"
            ], timeout=300)
            
            nuclei_out = f"{WORKSPACE}/nuclei_{self.session_id}.txt"
            if os.path.exists(nuclei_out):
                with open(nuclei_out) as f:
                    for line in f:
                        if line.strip():
                            self.findings.append({
                                "type": "CVE", "severity": "HIGH", "target": target,
                                "description": line.strip()[:150], "payload": "N/A",
                                "cvss": 7.5, "source": "nuclei"
                            })
                os.remove(nuclei_out)
            
            if os.path.exists(subs_file):
                os.remove(subs_file)
        except Exception as e:
            print(f"[!] Nuclei failed: {e}")
    
    def _payload_scan(self, target):
        require_intrusive_tests()
        target = require_authorized_target(target)
        print("[*] Testing custom payloads...")
        
        conn = sqlite3.connect(VECTOR_DB)
        conn.row_factory = sqlite3.Row
        vectors = conn.execute("SELECT payload, category, fitness_score FROM vectors ORDER BY fitness_score DESC LIMIT 50").fetchall()
        conn.close()
        
        self.stats["vectors_tested"] = len(vectors)
        
        for v in vectors:
            for endpoint in self.recon_results.get("endpoints", [])[:10]:
                self._test_payload(endpoint["url"], v["payload"], v["category"])
    
    def _test_payload(self, url, payload, category):
        require_intrusive_tests()
        url = require_authorized_url(url)
        test_params = ["id", "q", "query", "search", "page", "name", "url", "next", "data", "callback"]
        
        for param in test_params:
            test_url = f"{url}?{param}={payload}"
            try:
                r = self._safe_subprocess(["curl", "-s", "--max-time", "10", test_url], timeout=12)
                self.stats["requests_sent"] += 1
                if r and r.stdout:
                    response = r.stdout.decode().lower()
                    
                    indicators = ["error", "mysql", "syntax", "exception", "alert(", "script>", "xss", "sql"]
                    if any(x in response for x in indicators):
                        self.findings.append({
                            "type": category.upper(), "severity": self._cvss_to_severity(self._get_cvss(category)),
                            "target": url, "description": f"{category} via {param}",
                            "payload": payload, "cvss": self._get_cvss(category), "source": "vector"
                        })
                        return True
            except Exception:
                pass
        return False
    
    def _basic_tests(self, target):
        """Additional basic security tests."""
        # GraphQL endpoint test
        for endpoint in self.recon_results.get("endpoints", []):
            if "graphql" in endpoint["url"].lower():
                self._test_graphql(endpoint["url"])
    
    def _test_graphql(self, url):
        """Test GraphQL endpoint."""
        require_intrusive_tests()
        url = require_authorized_url(url)
        introspection_query = '{"query":"{ __schema { queryType { name } } }"}'
        try:
            r = self._safe_subprocess([
                "curl", "-s", "-X", "POST",
                "-H", "Content-Type: application/json",
                "-d", introspection_query,
                "--max-time", "10", url
            ], timeout=15)
            if r and r.returncode == 0:
                self.findings.append({
                    "type": "GRAPHQL_INTROSPECTION", "severity": "INFO",
                    "target": url, "description": "GraphQL introspection enabled",
                    "payload": "N/A", "cvss": 0.0, "source": "graphql"
                })
        except Exception:
            pass
    
    def _cvss_to_severity(self, cvss):
        if cvss >= 9.0:
            return "CRITICAL"
        elif cvss >= 7.0:
            return "HIGH"
        elif cvss >= 4.0:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_cvss(self, category):
        cvss_map = {
            "RCE": 9.1, "SQLI": 9.0, "XXE": 8.5, "SSTI": 8.5,
            "XSS": 6.1, "SSRF": 8.2, "IDOR": 7.1, "LFI": 7.5,
            "CMDI": 8.8, "OPEN_REDIRECT": 4.7, "SSRF": 8.2
        }
        return cvss_map.get(category.upper(), 5.0)
    
    def generate_report(self, target):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = f"{REPORTS_DIR}/{target}_{timestamp}.md"
        
        report = f"""# BugCrusher Hunt Report: {target}

**Session:** `{self.session_id}`  
**Date:** `{self.start_time.isoformat()}`  
**Duration:** `{self.stats['recon_duration'] + self.stats['scan_duration']:.2f}s`

---

## Recon

| Metric | Value |
|--------|-------|
| Subdomains | {len(self.recon_results['subdomains'])} |
| Live Hosts | {len(self.recon_results['ips'])} |
| Technologies | {len(self.recon_results['technologies'])} |
| Endpoints | {len(self.recon_results['endpoints'])} |

## Findings ({len(self.findings)})

| # | Type | Severity | CVSS | Target | Description |
|---|------|----------|------|--------|-------------|
"""
        
        for i, f in enumerate(self.findings, 1):
            report += f"| {i} | {f['type']} | {f['severity']} | {f['cvss']} | {f['target']} | {f['description']} |\n"
        
        report += f"""

## Stats

| Metric | Value |
|--------|-------|
| Vectors Tested | {self.stats['vectors_tested']} |
| Requests Sent | {self.stats['requests_sent']} |
| Worm Status | **{self.worm_status}** |

*Generated by BugCrusher v4.0 — {timestamp}*
"""
        
        with open(report_path, 'w') as f:
            f.write(report)
        
        print(f"[*] Report: {report_path}")
        return report_path

def main():
    # Check for --ai flag
    use_ai = "--ai" in sys.argv
    target_arg = None
    for arg in sys.argv[1:]:
        if not arg.startswith("--"):
            target_arg = arg

    if use_ai:
        print("[*] RAG AI mode enabled")
        try:
            from rag_ai.agent import create_agent
            agent = create_agent()

            if target_arg:
                report = agent.hunt(target_arg)
                print(report)
            else:
                hunter = BugCrusher()
                targets = hunter.load_targets()
                if not targets:
                    print("[!] No targets found in targets.md")
                    return
                for target in targets:
                    print(f"\n{'='*50}\nAI HUNTING: {target}\n{'='*50}")
                    report = agent.hunt(target)
                    print(report)
        except ImportError as e:
            print(f"[!] RAG AI not available: {e}")
            print("[!] Install deps: pip install -r rag_ai/requirements.txt")
        return

    # Standard mode
    hunter = BugCrusher()

    if target_arg:
        print(f"\n{'='*50}\nHUNTING: {target_arg}\n{'='*50}")
        hunter.recon(target_arg)
        hunter.scan(target_arg)
        hunter.generate_report(target_arg)
        return

    targets = hunter.load_targets()
    if not targets:
        print("[!] No targets found in targets.md")
        return
    
    for target in targets:
        print(f"\n{'='*50}\nHUNTING: {target}\n{'='*50}")
        hunter.recon(target)
        hunter.scan(target)
        hunter.generate_report(target)

if __name__ == "__main__":
    main()
