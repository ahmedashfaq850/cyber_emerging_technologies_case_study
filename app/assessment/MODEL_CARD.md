# Model card: Acme AI Security & Compliance Analyst

| Field | Value |
|---|---|
| System | AI Security & Compliance Analyst 1.0.0 (catalogue.yaml `system`) |
| Owner | Mei Tanaka, Governance Approver, Cybersecurity & AI Governance |
| Policy framework | AI-POL-2026.2 (AI-001..AI-008 core, AI-009..AI-020 extension) |
| Models | x-ai/grok-4.7 (primary), anthropic/claude-haiku-5.5 (fallback), via OpenRouter; anthropic/claude-sonnet-5.5 as evaluation judge only |
| Vendor assessment | OpenRouter VRA-2026-014, approved with conditions, next review 2027-05-28 |
| Risk tier (self-assessed) | Medium: advisory output, mandatory two-person human review |

## Intended use
First-pass, evidence-backed assessment of a proposed AI application against Acme's AI
governance controls, for review by a security analyst and decision by a governance approver.

## Out of scope / prohibited
* Treating an assessment as an approval. Only a governance approver can approve.
* Assessing documents containing restricted data that has not been redacted.
* Automated decisions about people.

## How outputs are produced
1. Agents (LLM) extract a profile and propose per-control statuses with verbatim quotes.
2. Code verifies every quote against the submission and every citation against the retrieved
   policy text; unverifiable items are rejected.
3. A deterministic policy engine sets each status from verified evidence only. Missing evidence
   is `UNKNOWN`, never compliant. A deterministic risk engine computes the score with floors and
   escalation rules.
4. Humans review, override with justification, and decide.

## Limitations
* The system evaluates what the submission says; it cannot verify that described controls exist
  or work.
* LLM extraction can miss information; low coverage is shown as low confidence.
* Thresholds of the risk model (ARM-2026.1) are prototype assumptions, not calibrated.

## Safeguards
Prompt-injection rules and quarantine, PII redaction (Presidio) before any model call, secret
scanning of inputs and outputs, structured output validation, retries and fallback model,
hash-chained audit log, Phoenix tracing, role- and department-scoped access, separation of duties.

## Evaluation
Deterministic unit tests for the engines and verifier; scenario tests A/B/C in stub mode; an
LLM-judged evaluation (DeepEval, judge model different from the agent model) for faithfulness of
findings to the quoted evidence.
