# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `master`.

## What is established
- Active reconnaissance is guarded by explicit authorized-scope configuration.
- The operator kill switch supports an environment flag and a marker file; marker verification now fails closed on filesystem errors.
- Queueing/automation and execution features remain high-risk capabilities and require an explicit operator scope.
- Assessed source revision: `a4f8bedf625e31c455de825147e974cabbf0c5d9`.

## Critical release blockers
1. Runtime databases, session records and log artifacts are tracked in the public repository. Their contents have not been classified in this assessment. Review them for secrets, target data and personal information; remove sensitive material from the working tree and Git history where appropriate, and rotate any exposed credentials.
2. Complete a command-by-command threat model for shell execution, plugins, imported intelligence and autonomous workflows. Treat all external content as untrusted.
3. Add isolated execution, hard per-target/per-run budgets, signed scope manifests and auditable approval for intrusive operations.
4. Add cross-platform path/ACL validation, especially Windows no-follow and reparse-point behavior.
5. Add secret redaction tests, dependency pinning/SBOM, reproducible builds, release signing, operational runbooks and independent security review.

## Evidence and limitations
The kill-switch regression tests and current CI pass at the recorded head. This does not establish that every execution path is covered by the guard or that tracked runtime artifacts are sanitized. Do not enable autonomous execution against targets without written authorization.
