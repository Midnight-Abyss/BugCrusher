# BugCrusher Security and Authorization Policy

## Active reconnaissance is deny-by-default

The active hunt engine and command-line reconnaissance entry point require both:
- `BUGCRUSHER_AUTHORIZED_SCOPE`: comma-separated DNS domains covered by written authorization.
- `BUGCRUSHER_SCOPE_ACK=I_HAVE_WRITTEN_AUTHORIZATION`: explicit operator acknowledgement.

Only the exact authorized domain and its subdomains are accepted. IP literals, URL strings, ports, paths and wildcard entries are rejected by the scope guard. Targets outside scope fail closed before reconnaissance or scan stages begin.

Example for a lab domain you own:

```sh
export BUGCRUSHER_AUTHORIZED_SCOPE="lab.example"
export BUGCRUSHER_SCOPE_ACK="I_HAVE_WRITTEN_AUTHORIZATION"
python hunt_agent.py lab.example
```

Do not use this tool against third-party systems without written permission and a defined testing scope. Respect program rules, rate limits, excluded assets and stop conditions. Do not run destructive tests or persistence mechanisms.

## Repository hygiene

Runtime databases, session records, logs, generated reports, local workspaces and credentials are ignored for future untracked files. Ignore rules do not remove already tracked artifacts or erase their history. Review those artifacts locally, preserve records that must be retained, and remove sensitive material from Git only through a separately reviewed cleanup. Rotate any credentials that may have been exposed.

## Remaining security work

- Add request-rate and concurrency budgets per authorized engagement.
- Persist scope provenance and expiry with every run.
- Add an operator stop control and immutable audit events.
- Validate tool arguments and target resolution at every adapter boundary.
- Add tests for subprocess timeouts, cancellation and network egress restrictions.


## Active-tool authorization layers

- DNS targets require `BUGCRUSHER_AUTHORIZED_SCOPE` and `BUGCRUSHER_SCOPE_ACK=I_HAVE_WRITTEN_AUTHORIZATION`.
- IP/CIDR, Nmap and SCADA targets require a separate narrow `BUGCRUSHER_AUTHORIZED_CIDRS` list and `BUGCRUSHER_CIDR_ACK=I_HAVE_WRITTEN_AUTHORIZATION_FOR_NETWORKS`. Networks broader than IPv4 /24 or IPv6 /64 are rejected. Execution Hive resolves the authorized DNS name once, validates every answer, rejects mixed-scope answers, and scans only the resulting literal IP addresses.
- Active reconnaissance in both primary hunt engines (including DNS/ping/HTTP probes), intrusive payload tests, exploit probes, rate-limit tests and active network actions require `BUGCRUSHER_ENABLE_INTRUSIVE_TESTS=true` plus `BUGCRUSHER_INTRUSIVE_TEST_ACK=I_HAVE_APPROVED_INTRUSIVE_TESTS`.
- Browser-cookie extraction requires `BUGCRUSHER_ENABLE_BROWSER_CREDENTIAL_TESTS=true` plus `BUGCRUSHER_BROWSER_CREDENTIAL_ACK=I_HAVE_APPROVED_BROWSER_CREDENTIAL_TESTS`. Session artifacts store token fingerprints, not raw cookie values.
- Guarded HTTP clients disable automatic redirect following. Redirect destinations must be separately validated before any follow-up request.
- The execution-hive SQLMap entrypoint requires the intrusive-test acknowledgement; its default profile uses low risk/level settings.
- These guards are code-level authorization controls, not a substitute for egress filtering, written engagement rules, or operator supervision.

- Physical-security checklist output requires `BUGCRUSHER_ENABLE_PHYSICAL_TESTS=true` and `BUGCRUSHER_PHYSICAL_TEST_ACK=I_HAVE_APPROVED_PHYSICAL_TESTS`. The checklist generator does not emit HID payloads, shell commands or covert-entry methods.
- The bounty submission helper is draft-only. It performs no provider API calls and marks every generated report `submitted=false`.
