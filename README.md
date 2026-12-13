# Bramble

Bramble is an experimental security assessment and vulnerability research toolkit. Active reconnaissance is restricted to explicitly authorized domains.

## Safety prerequisites

Before using any active hunt or reconnaissance entrypoint, configure both variables for a domain covered by written authorization:

```sh
export BUGCRUSHER_AUTHORIZED_SCOPE="lab.example"
export BUGCRUSHER_SCOPE_ACK="I_HAVE_WRITTEN_AUTHORIZATION"

# Required for Nmap/network scans; replace with the exact authorized lab range.
export BUGCRUSHER_AUTHORIZED_CIDRS="192.0.2.0/24"
export BUGCRUSHER_CIDR_ACK="I_HAVE_WRITTEN_AUTHORIZATION_FOR_NETWORKS"
```

The domain guard rejects URLs, IP literals, ports, wildcard entries and domains outside the allowlist. URL-based tools validate the parsed hostname; IP/SCADA tools require a separate narrow CIDR allowlist. Nmap additionally resolves the authorized hostname once, requires every returned address to fit the CIDR allowlist, and passes literal IP addresses to Nmap so it cannot silently re-resolve the hostname. Targets with mixed in-scope/out-of-scope DNS answers or more than eight addresses are rejected. Active reconnaissance and intrusive probes also require `BUGCRUSHER_ENABLE_INTRUSIVE_TESTS=true` and `BUGCRUSHER_INTRUSIVE_TEST_ACK=I_HAVE_APPROVED_INTRUSIVE_TESTS`. High-risk browser credential inspection requires its own separate acknowledgement. Redirect following is disabled in guarded HTTP probes. CI validates these boundaries and compiles the guarded entrypoints; CI does not scan external targets.

## Local setup

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p 'test_scope_guard.py' -v
```

Set `BUGCRUSHER_ROOT` to the project directory and `BUGCRUSHER_DATA_DIR` to a writable directory for runtime state. See [`.env.example`](.env.example).

## Security boundaries

- Use only assets included in written authorization and follow the engagement rules.
- Do not run destructive tests, persistence mechanisms or exploit chains outside an approved lab.
- Runtime databases, reports, session records and logs belong outside source control. Physical security outputs are approval-gated checklists; the bounty submission helper prepares local drafts only and never submits reports.
- Existing tracked artifacts are not removed by ignore rules; review them locally before any history cleanup.
- The current scope guard is applied to primary hunt/recon entrypoints. Every bundled script and skill entrypoint still requires a separate boundary review.

See [SECURITY.md](SECURITY.md) for the policy and [UPGRADE_ROADMAP.md](UPGRADE_ROADMAP.md) for prioritized engineering work.


## Static execution-surface inventory

Run `python scripts/audit_execution_entrypoints.py .` to inventory Python network and process imports/call sites, or add `--json` for machine-readable output. Treat every result as requiring review; this AST scan does not prove a call is guarded and cannot see dynamic imports, native extensions, shell scripts or all indirect call paths. CI must not use this tool to authorize or execute scans.
