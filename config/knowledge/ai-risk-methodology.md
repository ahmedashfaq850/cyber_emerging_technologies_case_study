# Acme AI Risk Methodology (ARM-2026)

Applies to AI-008. Implemented in code by app/assessment/risk_engine.py; thresholds are prototype assumptions to be calibrated against Acme's risk appetite.

## Dimensions (each scored 1 to 4)
- **D - Data sensitivity**: 1 public, 2 internal, 3 confidential (PII, employee, financial), 4 restricted (security logs, credentials, special category).
- **B - Business impact**: 1 low, 2 moderate, 3 high (influences decisions about customers, employees or money), 4 critical (employment, credit or regulatory decisions, or major financial/operational impact).
- **A - AI autonomy**: 1 informational only, 2 drafts or recommendations a human acts on, 3 primary input to a decision, 4 acts autonomously.
- **E - Exposure**: 1 internal only with no integrations, 2 internal integrations, 3 third-party AI services or APIs, 4 customer or public facing.

## Score
Risk score = (D + B + A + E) / 16 x 100. Bands: 25-39 Low, 40-59 Medium, 60-79 High, 80-100 Critical.

## Mandatory escalation (independent of the score)
- ESC-001: decisions about employment, credit or individuals require additional governance review (AI-008); tier at least High.
- ESC-002: confidential or restricted data sent to an external provider without verified masking and a DPA is escalated.
- ESC-003: an external AI provider without a completed vendor assessment requires vendor review.
- ESC-004: a critical-severity non-compliant finding blocks approval until resolved.
- ESC-005: autonomous actions require additional security review.

The numeric score never replaces control-level compliance decisions.
