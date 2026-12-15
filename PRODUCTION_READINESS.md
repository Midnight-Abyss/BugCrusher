# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `master`.

## What is established
- Active reconnaissance requires explicit authorized-domain acknowledgement; network scanning additionally requires a separate narrow CIDR allowlist and acknowledgement.
- Intrusive, browser-credential and physical-security workflows require distinct explicit approvals; an operator kill switch supports both an environment flag and a marker file, and verification errors fail closed.
- The Nmap execution path resolves the approved hostname once, validates every answer against the CIDR allowlist, rejects mixed-scope and excessive answer sets, and passes literal IP addresses to Nmap to prevent silent hostname re-resolution by that scanner.
- HTTP redirect following is disabled in guarded probes; active entrypoint tests verify that missing authorization prevents subprocess/network execution.
- SCADA Modbus register reads now require the intrusive-test acknowledgement immediately before socket creation; the regression test verifies that the socket factory is not reached without approval.
- Windows subprocess regression tests cover capture and timeout behavior.
- Exact-head CI run `49660464009` passed authorization, active-entrypoint, DNS-scope, submission-draft and Windows subprocess checks, including ambiguous URL authority rejection.
- Assessed source revision: `30be68748caef5e868ea07e187695bc40303ea5c`.

## Remaining Tier 4 gates
1. Complete command-by-command review of every bundled skill and script; the current guard coverage is not proof that every active entrypoint is protected.
2. Add socket-level egress enforcement and DNS pinning for URL-based tools that still connect by hostname; the Nmap literal-IP path does not protect other clients.
3. Add isolated execution, hard per-target/per-run budgets, signed scope manifests and auditable approval for intrusive operations.
4. Review tracked runtime databases, reports, session records and logs for secrets, target data and personal information; remove sensitive material from history and rotate exposed credentials where appropriate.
5. Add secret-redaction tests, dependency pinning/SBOM, reproducible builds, release signing, operational runbooks and independent security review.

## Release boundary
CI validates authorization controls and safe failure paths; it does not scan external targets. Use only assets covered by written authorization. No active test should run against a target merely because it is syntactically in scope.
