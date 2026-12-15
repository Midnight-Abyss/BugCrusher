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


## Implementation update — 2026-12-14 (scope-guard regression discovery)

- Moved the trailing-root-dot regression tests into the discovered ScopeGuardTests class; they had previously been nested after the module's unittest entrypoint and were not part of normal discovery.
- Added an IDNA dot-separator regression using a literal ideographic full stop (U+3002), confirming it canonicalizes to the same ASCII DNS boundary before authorization comparison.
- No active scans were run. Validation: BugCrusher Safety CI passed on commit c42f0f8a.


## Implementation update — 2026-12-14 (central operator stop control)

- Reconnaissance found that the legacy `WormKillSwitch` class was not imported by the guarded execution entrypoints; its prompt-pattern scoring was not a reliable execution stop mechanism.
- Added a central operator kill switch to `scope_guard.py`: process-level environment stop and a configurable marker-file stop.
- The stop is checked before DNS-scope, URL-scope, CIDR-scope, intrusive-test, browser-credential and physical-test authorization can succeed. Marker-state verification errors fail closed.
- Added tests proving the stop blocks every central authorization gate and that marker creation halts execution.
- Operational requirement: configure the same marker path in every worker/service process; this is a cooperative application-level stop, not an OS/network firewall or process supervisor. Existing tracked logs/databases remain an operator data-retention review item.


## Implementation update — 2026-12-14 (kill-switch cancellation propagation)

- Wired the global stop check into the shared subprocess launcher used by both primary hunt engines, preventing a new external command from launching after the stop is activated.
- Added a stop check before each direct TCP port-probe operation in the standalone reconnaissance agent and guaranteed socket closure with `finally`.
- Added regression tests proving subprocess launch is blocked and a multi-port scan stops before its next socket operation when the marker appears.
- The stop remains cooperative: a subprocess or network operation already in progress is not forcibly terminated. Process-group cancellation and OS/network enforcement remain open production controls.


## Implementation update — 2026-12-14 (stop-marker test discovery)

- Moved the hunt-engine pre-launch kill-marker test and the direct TCP probe cancellation test inside the test class so normal test discovery executes them.
- Validation: BugCrusher Safety CI passed on commit `ab22248c25f34f8565a0ea83a853ac29bd94141c` (run 49345627851).
- These tests verify pre-launch blocking and cancellation checks between socket operations. They do not prove termination of an already-running subprocess; process-group cancellation remains an open release gate.


## Implementation update — 2026-12-14 (active subprocess cancellation)

- Replaced blocking `subprocess.run` calls with monitored `Popen` execution in a dedicated process group/session.
- The global kill switch is rechecked while a child is running. When activated, the engine terminates the process group and raises `PermissionError` instead of allowing the hunt to continue.
- Timeout handling now terminates the full process group, escalates from graceful termination to forceful termination, and preserves the existing `None` failure contract.
- Added deterministic regression tests for a kill marker created after process launch and for timeout-driven process-group termination.
- Validation remains CI-gated; no scanner, exploit, malware, or network operation was run as part of this implementation.

## Implementation update — 2026-12-14 (legacy engine cancellation parity)

- Replaced the legacy `hunt_engine_v4.py` blocking `subprocess.run` wrapper with monitored `Popen` execution in a dedicated process group/session, matching the primary engine's cooperative kill-switch polling and timeout termination behavior.
- Process groups are terminated and escalated on timeout or when the shared stop marker activates. Timeouts must now be finite, positive and no greater than 300 seconds; booleans, NaN, infinity, `None` and larger values fail before process creation.
- Added regression coverage for in-flight kill-marker cancellation and invalid timeout rejection in the legacy engine. Windows process-tree containment still requires a Windows-specific qualification run; this does not claim OS-level network enforcement.


## Hunt subprocess descriptor isolation (2026-12-15)

- The v4 hunt engine now redirects child stdin to DEVNULL and explicitly closes inherited file descriptors when launching monitored subprocesses. This reduces accidental terminal interaction and prevents unrelated parent descriptors from leaking into scanner/tool processes.
- Added a deterministic regression asserting stdin, close_fds and shell=False launch properties.
- Process-group cancellation remains platform-dependent. Windows descendant-process containment is still not qualified by this change and remains an explicit release gate.


## Implementation update — 2026-12-15 (bounded subprocess argument vectors)

- The v4 hunt engine now rejects command strings, empty vectors/arguments, non-string values, NUL bytes, arguments longer than 4 KiB, and vectors larger than 128 entries before process creation.
- The capture option must be an actual boolean. Existing shell=False, closed inherited descriptors, DEVNULL stdin, process-group monitoring, stop-marker enforcement and finite timeout checks remain in place.
- Added a regression proving malformed or oversized argument vectors never reach Popen.
- Boundary: this is input-shape hardening, not an executable allowlist or OS sandbox. Tool path resolution and Windows process-tree containment remain separate controls.


## Implementation correction — 2026-12-15 (actual NUL-byte rejection)

- Corrected the v4 argv validator to reject an actual NUL byte rather than the two-character escape spelling.
- Updated the regression vector to contain a real NUL character in the Python string at test runtime. This closes a mismatch between the intended argument validation and the literal previously checked.
- This does not add executable allowlisting or bound captured subprocess output; both remain separate controls.


## Implementation update — 2026-12-15 (bounded hunt-engine subprocess capture)

- Hardened the active hunt engine subprocess boundary: argument vectors are bounded and reject NUL/empty/oversized values; stdin is detached; file descriptors are closed; shell execution remains disabled.
- Captured stdout and stderr are drained concurrently and capped at 1 MiB per stream. Exceeding either cap terminates the process group and returns no partial result. This prevents unbounded in-memory output accumulation and avoids pipe deadlocks.
- Added regression tests for invalid argument vectors, multi-megabyte stdout/stderr output and normal bounded output. Existing stop-marker and timeout test doubles remain supported.
- This change covers hunt_engine.py; the separate hunt_engine_v4.py entrypoint still requires parity review and the Windows process-tree path still requires Windows CI qualification.


### Subprocess descendant-pipe cleanup correction

- Tightened output-reader cleanup for the case where the process leader exits but a descendant retains inherited stdout/stderr handles. If reader threads do not reach EOF, the engine now force-kills the process group before its final bounded join.
- This avoids mistaking a reaped leader for a fully closed process tree. Windows descendant containment remains unqualified and needs a Windows runner.


### v4 subprocess parity

- Applied the same 1 MiB-per-stream capture ceiling, concurrent draining, kill-switch/timeout handling and descendant-pipe cleanup to the separate hunt_engine_v4.py entrypoint.
- Added a multi-megabyte stdout/stderr regression against the v4 implementation. Both active engine files now carry the same subprocess capture ceiling; Windows process-tree behavior still needs native Windows CI qualification.


### Subprocess cancellation cleanup

- Added explicit reader-thread shutdown on output overflow, timeout and kill-switch cancellation for both hunt-engine entrypoints. The process group is force-killed if inherited output pipes remain open after graceful termination, and reader threads receive a final bounded join.


## Implementation update — 2026-12-15 (native Windows subprocess qualification)

- Added a dedicated `windows-latest` CI job for both active hunt-engine subprocess wrappers.
- Native Windows regression tests exercise real child processes for bounded stdout/stderr capture, normal bounded output, and timeout termination. Both engine entrypoints are covered.
- This qualifies parent-process capture and timeout behavior on the Windows runner. It does not prove reliable termination of arbitrary detached descendants or Job Object containment; those remain explicit process-tree hardening work.

## Implementation update — 2026-12-15 (Windows Job Object containment)

- Both subprocess engine entrypoints now create a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, assign each child process to it, terminate the whole assigned job on timeout/cancellation/output overflow, and close the job on normal completion so surviving descendants are not orphaned.
- Win32 API signatures are explicitly declared to preserve pointer-width handles on 64-bit Windows. Assignment failure terminates the launched child and fails closed.
- Added native Windows regressions for descendant cleanup both when the parent exits normally and when the command times out, across both engine entrypoints.
- **Containment boundary:** assignment occurs immediately after `Popen` returns; because standard `subprocess.Popen` does not expose a suspended primary-thread handle, this implementation cannot eliminate the very small pre-assignment child-spawn race. A descendant that escapes before assignment is not proven contained. Stronger race-free containment requires a suspended native process-creation path or a Windows launcher that assigns the process to a Job Object before resuming it. Nested-job restrictions imposed by the host may also cause assignment to fail; the engine fails closed in that case.

## Validation follow-up — 2026-12-15 (Windows process-tree tests)

- The first descendant-survival test used a one-second marker delay, shorter than the engine's bounded pipe-drain grace period, so the grandchild could finish before cleanup was invoked. Increased the test child lifetime to three seconds so the assertion measures containment rather than test scheduling.
- Closed stdout/stderr pipe objects after reader shutdown to eliminate Windows ResourceWarnings and ensure handle cleanup on normal completion and cancellation.
- Re-run native Windows CI on the new exact branch HEAD; earlier Job Object test results are not accepted as passing.


## Implementation update — 2026-12-15 (race-free Windows Job Object assignment)

- Both subprocess entrypoints now create Windows children with the Win32 `CREATE_SUSPENDED` flag, assign the process handle to the kill-on-close Job Object, and only then resume the initial thread.
- The initial thread is located through a Toolhelp thread snapshot. The launcher fails closed if it cannot identify exactly one suspended initial thread or if its suspend count is unexpected; closing the assigned job terminates the still-suspended process.
- Added a Windows regression that asserts the child has not executed at either assignment or pre-resume checkpoint, then verifies normal completion after resume.
- This removes the prior post-`Popen` execution window for these launcher paths, subject to Windows Job Object assignment being supported by the host's nesting policy. Windows CI is required to validate native API behavior.


## Implementation update — 2026-12-15 (Windows Job Object rejection regression)

- Added a native Windows regression for the host refusing `AssignProcessToJobObject`, covering both active hunt-engine entrypoints.
- The expected behavior is fail-closed: the suspended child is terminated and waited, the unassigned Job Object handle is closed by the caller, and the child marker must never be created.
- This validates rejection handling on the GitHub Windows runner; it does not qualify every nested-job policy, enterprise endpoint-control configuration, or breakaway restriction. A host that rejects assignment must continue to produce no child execution.


## Implementation update — 2026-12-15 (Windows initial-thread resume failure)

- Added a native Windows regression for both active hunt-engine entrypoints where the Job Object assignment succeeds but resuming the suspended primary thread fails.
- The expected behavior is fail-closed: terminate the assigned job, return no successful subprocess result, and never allow the child marker to appear.
- This tests an explicit startup-failure edge on the Windows runner. It does not qualify every nested Job Object policy or detached-process behavior on all supported Windows builds.

## Implementation update — 2026-12-15 (scope parser validation)

- Fixed the missing regular-expression import used by the HackerOne/Bugcrowd program-handle validator. Without it, validation raised NameError before the parser could return its intended invalid-handle result.
- Expanded regression coverage for non-string handles, path/query delimiters, percent-encoded separators, overlong handles, and accepted platform slug characters.
- Invalid handles are rejected before either platform HTTP client is called.

## Implementation update — 2026-12-15 (scope provider failure semantics)

- HackerOne and Bugcrowd non-success HTTP responses now produce explicit provider-status errors instead of returning an apparently successful empty scope.
- Provider exceptions expose only the exception class, not raw exception text that may contain request or environment details.
- Regression tests cover HTTP 403 and sanitized timeout failures for both adapters. These tests use mocks; no provider API requests are made in CI.

 
## Implementation update — 2026-12-15 (malformed scope-provider payloads)

- HackerOne and Bugcrowd adapters now validate JSON root objects, collection shapes, and required field types before publishing parsed scope.
- Malformed JSON or schema-incompatible payloads return an explicit error and clear all partially accumulated scope, avoiding a misleading partial/empty success result.
- Added mocked regressions for malformed roots, malformed asset collections, invalid field types, and JSON decoding failures. No live provider calls or credentials are used.
- Schema validation is intentionally limited to the fields consumed by this parser; it does not establish provider authenticity, freshness, or completeness.


## Implementation update — 2026-12-15 (bounded provider response streaming)

- HackerOne and Bugcrowd scope requests now use streamed HTTP responses and enforce a 2 MiB ceiling over the decoded response body before JSON parsing.
- The adapters close response streams on both successful parsing and non-success HTTP status paths; oversized or invalid streams return explicit provider errors and cannot publish partial scope.
- Added mocked tests for a single oversized chunk, streamed request mode, response closure, malformed JSON and schema errors. No live provider requests or API credentials are used.
- The cap bounds retained response content but an HTTP library may allocate an individual yielded chunk before application code can inspect its size; the parser rejects it before retaining/concatenating it.


## Implementation update — 2026-12-15 (provider scope schema bounds)

- Added a maximum of 10,000 provider asset/reward records per response and bounded consumed asset identifiers, categories, and reward severity strings.
- HackerOne reward ranges now require finite, non-negative numeric values with minimum no greater than maximum; booleans, strings, NaN, infinities, and inverted ranges are rejected.
- Malformed payloads clear all accumulated scope rather than returning partial results. Added mocked regressions; no provider API calls were made.
- The 2 MiB streamed body cap remains the outer response bound; these checks add schema-level cardinality and field validation.

## Implementation update — 2026-12-15 (extreme provider reward values)

- Reward amount validation now catches integer-to-float overflow from math.isfinite() and classifies extremely large integer values as malformed provider data.
- Added regressions for zero, ordinary positive/negative values, booleans, infinities, NaN and an integer too large for float conversion.
- This closes an exception-path gap in provider payload validation; no provider requests or credentials were used for the tests.


## Implementation update — 2026-12-15 (URL parser differential hardening)

- The active-scope URL guard now rejects ASCII control characters, whitespace and backslashes before calling `urllib.parse.urlsplit`.
- Python's URL parser strips selected control characters and its backslash handling differs from browser URL parsers. Rejecting ambiguous raw inputs avoids authorizing a parsed representation that a downstream browser/client may interpret differently.
- Added negative tests for tab/newline path characters and a backslash authority/userinfo ambiguity.
- This is input canonicalization hardening; it does not replace validation at each downstream HTTP client or enforce DNS/IP resolution policy.
