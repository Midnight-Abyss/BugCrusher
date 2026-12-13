# Cloud experiment map

## P0 — Execution isolation and evidence
- Easy: separate model inference from tool execution; typed tool contracts.
- Easy: offline tests for scope propagation, capability denial and evidence provenance.
- Medium: disposable Lambda MicroVM/container or Modal Sandbox for untrusted code; isolate credentials and egress.
- Hard: per-job identity, egress allowlists, signed artifacts, runtime telemetry and teardown verification.

## P1 — RAG and model alternatives
- Easy: provider-neutral LLM/embedding configuration with local Ollama default.
- Medium: compare Bedrock model APIs/Knowledge Bases with local Chroma and managed vector stores.
- Hard: evaluation corpus, retrieval quality, prompt-injection resistance and model/tool permission separation.

## P2 — Queue and artifact pipeline
SQS + Step Functions vs Temporal/Cloudflare Queues; S3 vs R2; Bedrock vs OpenRouter/Fireworks vs local models.

## Non-absolute path
Isolation and authorization tests precede remote execution. RAG experiments can use fixtures. No active scans, credentials or customer data in cloud experiments without explicit scope.

## Acceptance
Written scope, deny-by-default tools, per-job sandbox, no host credential inheritance, bounded egress, immutable evidence and teardown.