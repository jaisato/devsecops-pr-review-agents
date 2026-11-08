# ADR-0007: Langfuse Cloud (EU region) for agent traces, public links only for public repositories

- Status: accepted

## Decision
Langfuse Cloud EU (Hobby plan) through the LangChain callback handler; trace ids are derived from the run id so
resumed runs append to the same trace. Every payload passes a secret-redaction mask. Traces are made public
(`set_current_trace_as_public`) only for public repositories and linked from the review.

## Alternatives
Self-hosting Langfuse v3 needs ClickHouse, Redis and S3 - more memory than the whole application on the budget VM.

## Consequences
Prompts and code from public repositories become publicly visible in traces (they are already public); private
repositories never get public links. Langfuse is a sub-processor listed in PRIVACY.md.
