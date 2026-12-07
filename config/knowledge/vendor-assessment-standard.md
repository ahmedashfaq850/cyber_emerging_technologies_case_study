# Acme Third-Party AI Vendor Assessment Standard (VAS-2026)

Applies to AI-006 and AI-015. Acme internal summary aligned to NIST AI RMF GOVERN 6 and OWASP LLM Top 10 (LLM03 Supply Chain).

## When an assessment is required
Any use of an AI model, API or AI-enabled SaaS that is not hosted and operated by Acme, including LLM APIs, embedding APIs, model gateways and AI features inside existing SaaS products.

## Minimum evidence before production
- Completed vendor security questionnaire and an approved Vendor Risk Assessment (VRA) reference.
- Signed Data Processing Agreement covering purpose limitation, sub-processors, breach notification (72 hours) and deletion on termination.
- Written confirmation that Acme data is not used to train or improve the provider's models.
- Documented retention period for prompts and outputs (zero-retention preferred) and the hosting region.
- Provider security posture: SOC 2 Type II or ISO 27001 certificate, penetration test summary.

## Assessment outcomes
- **Approved**: may be used for data up to the classification stated in the VRA.
- **Approved with conditions**: conditions (e.g. "redact PII before prompts") become mandatory controls of every use case.
- **Rejected / pending**: the provider must not receive Acme data; use cases depending on it cannot be approved.
