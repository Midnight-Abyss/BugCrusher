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

## AWS emerging capability to evaluate

- **Amazon Bedrock AgentCore Runtime:** the newer runtime and runtime-instance options are available in Mumbai, making it a viable isolated-agent experiment alongside Modal Sandboxes. Runtime instances use provisioned EC2-backed capacity and incur compute charges; the newer microVM runtime has different lifecycle and pricing characteristics. Evaluate tool authorization, identity, network egress, session persistence and teardown independently. Do not assume every AgentCore capability (notably the Harness) is available in the same region. See https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-regions.html and https://aws.amazon.com/about-aws/whats-new/2026/11/agentcore-aws-regions/.


- **S3 Vectors is available in ap-south-1 (Mumbai)** and can be evaluated as a managed RAG index alongside local Chroma. AgentCore Runtime is available in Mumbai, but do not conflate Runtime availability with every AgentCore capability or with application-level authorization. https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-regions-quotas.html and https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-regions.html.
