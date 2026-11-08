# ADR-0004: Provider-agnostic LLM layer, Gemini by default, two tiers

- Status: accepted

## Decision
- `LLMClient` protocol with `structured(task, tier, system, user, schema)`; every call returns a validated
  Pydantic object plus token usage and cost.
- Two tiers: `fast` (`gemini-3.8-flash`: diff triage, functional tests, failure classification, summary) and
  `strong` (`gemini-4-argon`: security review, proof-of-concept tests). Model ids and prices are configuration.
- Optional fallback provider (`openai`/`anthropic` extras) and Vertex AI in `europe-west4` for EU data residency.
- A per-review cost cap (`CostMeter`) and a monthly budget that degrades the service to SAST-only.
- `ScriptedLLM` (deterministic double) for tests, evaluation plumbing and the compromised-model red-team mode.

## Consequences
- Switching providers is configuration; prompt versions are recorded in every review and trace.
- Prices in `config.DEFAULT_PRICES` must be checked against the provider's price list before publishing numbers.
