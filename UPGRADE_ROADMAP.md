# BugCrusher Upgrade Roadmap

## Objective
Keep active security testing restricted to explicitly authorized assets, then make the workflow reproducible, bounded and portable.

## Priority map (each tier ordered easiest → hardest)

### P0 — Authorization and data safety
1. Require an explicit authorized-domain allowlist and acknowledgement before active reconnaissance. **Implemented across primary hunt/recon, execution-hive, blind testing, GraphQL and session-testing entrypoints.**
2. Reject out-of-scope domains, IP literals, URLs, ports and wildcard entries. **Implemented and tested.**
3. Ignore local runtime databases, logs, reports, workspaces and credentials for future untracked files. **Implemented; existing tracked artifacts remain.**
4. Review tracked runtime/session artifacts locally and decide on credential rotation and history cleanup. **Operator action required.**
5. Require separate narrow CIDR authorization for SCADA/network tools and explicit intrusive-test/browser-credential acknowledgements. **Implemented for reviewed entrypoints; CI tests fail-closed behavior.**
6. Bind Nmap scans to validated DNS answers, reject mixed-scope resolution and cap target address fan-out. **Implemented for Execution Hive; regression tests added.**
7. Make physical security output explicitly approved and non-executing; keep bounty submission draft-only until provider APIs and approval workflows are reviewed. **Implemented.**
8. Complete the remaining entrypoint audit, including the cloud enumeration stub and future external submission integrations. **In progress; no claim of full repository-wide coverage yet.**

### P1 — Engagement controls
1. Add scope expiry, evidence of authorization and target provenance to each run.
2. Add per-target request, concurrency and time budgets.
3. Enforce outbound allowlists at the network boundary, not only in argument validation.
4. Add a global stop control, cancellation propagation and tamper-evident audit logs.

### P2 — Portability and quality
1. Replace hard-coded workspace paths with configurable project/data roots. **Implemented for primary hunt and recon entrypoints.**
2. Add deterministic unit tests for target parsing, tool arguments, timeouts and cancellation.
3. Add structured findings with CWE/CVSS references and reproducible evidence.
4. Add adapter contracts for scanner tools and OS-specific behavior.

### P3 — Advanced orchestration
1. Add sandboxed tool workers with least-privilege identities.
2. Add reproducible scan plans and human approval gates.
3. Add multi-agent coordination only after scope, budget and stop controls are enforced everywhere.

### Local submission draft boundary
- Bound program identifiers and report fields; reject control characters, oversized payloads and non-text values before retaining drafts.
- Normalize draft timestamps to UTC. The adapter remains local-only and does not transmit reports.

## Non-linear implementation workflow
Complete a safety boundary before adding another active tool. Continue independent test, portability and reporting work when an integration is blocked. Never run a scan as part of CI; CI validates the guardrails only.

## Exit criteria
Every active execution path enforces written scope, budgets and a stop condition; local state is not committed; findings are reproducible and attributable.


## Completed implementation slice — active reconnaissance gate

- [x] Require the explicit intrusive-test acknowledgement before either primary hunt engine performs active reconnaissance.
- [x] Add regression coverage proving the engines fail closed before invoking subprocess/network helpers when the acknowledgement is absent.
- [x] Align the README and security policy with the actual two-stage domain-scope and intrusive-action requirements.
- [x] Require separate CIDR approval for Nmap, validate every DNS answer and pass literal IPs to prevent Nmap from re-resolving a hostname after validation.
- [x] Add tests proving Nmap fails closed without CIDR approval and rejects mixed in-scope/out-of-scope DNS answers.


## Implementation update — 2026-12-13

### Authorization hostname canonicalization
- Reject multiple trailing DNS root dots instead of silently collapsing ambiguous host representations; retain support for one valid trailing root dot.

This slice is committed to `main`. CI and regression-test status are tracked in the implementation batch report; unresolved higher-priority roadmap items remain open.


## Implementation update — 2026-12-13 (cloud adapter capability contract)

- The CloudStrike placeholder now exposes a machine-readable capability report that explicitly states provider enumeration, network access and credential discovery are unavailable.
- Provider names are sourced from one canonical supported-provider set.
- Regression coverage ensures importing or querying capability status does not activate SDKs, discover credentials or make network requests.
- Provider-specific cloud enumeration remains intentionally unimplemented until authorization, least-privilege identity, read-only API scopes, request budgets and audit controls are designed and tested.


## Implementation update — 2026-12-13 (cloud placeholder static audit)

- Added an AST-based regression guard that rejects cloud SDK, HTTP, socket and subprocess imports in the disabled CloudStrike placeholder.
- The guard also rejects environment lookup through `getenv`, preventing the placeholder from silently growing credential-discovery behavior.
- Provider enumeration remains disabled; this is a focused placeholder boundary check, not a complete audit of every repository entrypoint.

 
## Implementation update — 2026-12-13 (GraphQL and blind-probe authorization audit)

- Reconnaissance found several HTTP methods that validated target scope but did not require the separate intrusive-test acknowledgement before issuing requests.
- Added the intrusive approval gate to GraphQL schema introspection, field duplication, Apollo trace probing and SDL enumeration.
- Added the same gate to Blind Hunter baseline measurement; previously only payload testing and scan orchestration required approval.
- Added regression tests that patch HTTP methods and prove no request is issued when written scope is present but intrusive approval is absent.
- This closes the identified method-level gaps only. The broader repository-wide entrypoint audit remains in progress; other scripts and transitive integrations still require review.


## Implementation update — 2026-12-13 (scheduled hunt authorization boundary)

- The scheduled `HuntAgent.run_hunt` entrypoint now requires both the exact authorized-domain scope and the separate intrusive-test enable flag/acknowledgement before importing or invoking the active hunt engine.
- Added a regression test proving a target with written scope but no intrusive approval is rejected at the scheduled-agent boundary.
- This does not authorize unattended scanning by itself; operators must explicitly configure both controls, and the downstream engine retains its own per-operation checks.


## Remaining release phases — 2026-12-14

- **P0 — Authorization closure:** complete a repository-wide inventory of network/process entrypoints and prove every active path reaches the correct domain/CIDR and intrusive-test acknowledgement before network activity. Existing guards cover identified entrypoints, not every script by formal proof.
- **P1 — Least privilege:** define read-only provider scopes, per-integration credentials, request/time budgets, and auditable target/operation records.
- **P2 — Isolation:** move intrusive engines into constrained worker processes with bounded CPU, memory, filesystem and network access.
- **P3 — Reporting:** add reproducible finding provenance and explicit evidence/false-positive states. No cloud enumeration or active testing is enabled by default.


## Implementation update — 2026-12-14 (execution entrypoint inventory)

- Added a repository-wide Python AST inventory tool for network/process imports and recognizable call sites. It skips generated/virtualenv trees, records parse errors instead of silently omitting files, and emits human-readable or JSON output.
- Added tests for aliased imports, network/process calls, skipped generated trees and syntax-error reporting.
- This produces a review queue, not a proof of authorization: dynamic imports, indirect wrappers, native extensions, shell scripts and call-graph reachability are not fully modeled. The repository-wide gate remains open until every finding is manually classified and active call paths are tested against scope and intrusive-approval guards.


## Implementation update — 2026-12-14 (CI execution-surface inventory)

- CI now runs the repository-wide Python network/process AST inventory, executes its regression tests, and publishes the JSON review inventory as a workflow artifact.
- Findings intentionally do not fail CI automatically: imports and call sites require contextual classification, and an automatic allow/deny rule would create false confidence. Audit errors remain explicit findings. This makes the inventory continuously reviewable without treating static analysis as authorization proof.


## Cloud experimentation plan — 2026-12-14

A project-specific alternatives matrix and prioritized, non-linear implementation path is maintained in [docs/EXPERIMENTAL_ALTERNATIVES.md](docs/EXPERIMENTAL_ALTERNATIVES.md). The plan separates low-risk local contract work, opt-in cloud prototypes, and production-only validation. No paid AWS resources or external provider accounts were provisioned as part of this planning commit. Local/offline behavior remains the baseline; provider migrations require parity tests and explicit operational approval.


## Cloud experiment implementation — 2026-12-14

- Added a deny-by-default sandbox job manifest for local, Lambda MicroVM or Modal Sandbox execution. It requires explicit authorization confirmation, hashes exact scope, defaults to no credentials/no network and caps runtime; it does not launch jobs.
