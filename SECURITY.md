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
