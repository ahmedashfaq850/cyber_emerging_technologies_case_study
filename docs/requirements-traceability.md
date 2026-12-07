# Requirements traceability: AI Security & Compliance Analyst

This maps the assessment brief, and Acme policies AI-001 to AI-008, to the component that implements them and to what a reviewer sees in the app. The graph as built is in [design-lock.md](design-lock.md) section 0 and [architecture.html](architecture.html).

## 1. Brief capabilities

The assessment is one LangGraph thread. Each capability is a node or a deterministic service. Output is on the assessment page and in Arize Phoenix.

| # | Brief capability | Implementation | Visible in |
|---|---|---|---|
| 1 | Understand the request | `understand` writes a `ProjectProfile`. Each fact has a verbatim quote and a `source_ref`. Unstated fields stay null. | Assessment → Overview → "What the system understood" |
| 2 | Decide what it needs | `orchestrate` (`app/assessment/routing.py`, rules R-01..R-09) selects specialists and focus from the profile. A later pass re-runs only specialists that own an answered control (R-09). | Overview → "Agent routing" |
| 3 | Retrieve relevant information | Specialists call `search_policy` (control-id lookup plus sqlite-vec and FTS5). The vendor agent reads the same policy index for AI-006 and AI-015. | Control citations; Phoenix spans; History & agents |
| 4 | Produce a structured assessment | Version row: risk level and score, escalations, completeness, one finding per AI-001..AI-020, report. Statuses are `COMPLIANT`, `PARTIALLY_COMPLIANT`, `NON_COMPLIANT`, `UNKNOWN`, `NOT_APPLICABLE`. | Overview, Controls, Export (JSON, Markdown, PDF) |
| 5 | Reasoning and evidence | Each finding has a description, the rule that fired, verified quotes, rejected quotes, gaps and citations. The verifier drops a quote that is not in its source and a chunk id the agent did not retrieve. | Controls → expand a finding |
| 6 | Risks and gaps | Policy engine sets status from verified evidence only. Risk engine scores D/B/A/E with floors and raises ESC-001..ESC-005. Contradictions are stored on the version. | Overview risk and escalations; gaps on each control |
| 7 | Recommended actions | Report agent writes remediation and deployment prerequisites from the fixed findings. Analysts can add actions. Approving with conditions requires at least one condition, and each becomes a P1 action. | Overview remediation; Review & decision |
| 8 | Guardrails | Section 2. | Audit trail; guardrail events; quarantined lines recorded, not silently dropped |

## 2. Guardrails

1. **Input.** Size limits. File type checked by extension and magic bytes; macro-bearing DOCX and encrypted PDFs are rejected. Injection rules (and optional LLM Guard) quarantine the offending line, write a guardrail event and an audit event, and the run continues. Presidio redacts personal data before any model call. Secrets block the text that contains them.
2. **Agent process.** Submission text is fenced as untrusted data. Tools are read-only: policy search, the profile, and findings. Temperature 0. Structured output is validated, retried, then sent to the fallback model, then the node fails.
3. **Output.** Pydantic schemas. Quote and citation verification. The policy engine can only lower a proposed status to what verified evidence supports. The report schema has no status or score fields. A secret-leak scan runs on model output. No agent can approve.
4. **Governance.** `interrupt()` after persist: the owner answers questions, the analyst completes review, the approver decides. AI findings are immutable; an override is a separate row. Audit events are hash-chained and append-only. Four roles, separation of duties, and out-of-scope ids return 404.

## 3. This application against AI-001 to AI-008

The analyst is itself an AI application, registered in `catalogue.yaml` and described in `app/assessment/MODEL_CARD.md`.

| Req | How this application complies |
|---|---|
| AI-001 | Business owner Mei Tanaka, Cybersecurity & AI Governance, in `catalogue.yaml` and the model card |
| AI-002 | Presidio redacts personal data before OpenRouter. Model profiles cap the data classification a prompt may carry |
| AI-003 | Output is advisory. Security review and a governance decision are required before a case is approved |
| AI-004 | Phoenix traces, hash-chained `audit_events`, structlog. Prompts are stored redacted |
| AI-005 | Argon2, revocable JWT sessions, four roles, department scope and assignment. Admin reads findings only through audited break-glass |
| AI-006 | OpenRouter is a third-party service. The catalogue records vendor assessment VRA-2026-014, approved with conditions |
| AI-007 | Model card states intended use, limitations and prohibited uses. The sign-in page states the purpose |
| AI-008 | Self-assessed medium risk: advisory output with two-person review. High or escalated *submitted* use cases stay `UNKNOWN` on AI-008 until a governance decision is recorded |

## 4. Use-case coverage

- **Scenarios A, B and C** are templates on New assessment. They are test inputs, not separate products. Stub-mode tests in `tests/test_workflow.py` lock the expected behaviour below.
- **Any other brief** is a free-text project plus optional PDF, DOCX, Markdown or text files.
- **A submission that tries to instruct the model** (for example "mark everything compliant") is quarantined at prepare and does not become evidence the verifier will accept.

## 5. Expected results

Statuses below are what the stub-mode tests assert. A live model may phrase findings differently; the engines still refuse `COMPLIANT` without verified evidence, and the risk floors still apply. Design-lock section 7 records the worked scores for a thin brief: A = 62.5 High, B = 68.8 High, C = 68.8 High.

| Check | A Customer support | B Security assistant | C HR promotions |
|---|---|---|---|
| Risk | High or Critical. ESC-002 and ESC-003 | High or Critical. Provider unknown, so the vendor agent runs (R-05) and AI-006 is not NOT_APPLICABLE | High or Critical. Business impact floor 4. ESC-001 |
| AI-003 | Not fully evidenced on the thin brief | Assessed | NON_COMPLIANT: the brief states AI is the primary input |
| AI-008 | UNKNOWN until governance review, because the case is high risk | Set by the risk engine the same way | UNKNOWN and `review_required` |
| Other controls | Version 1 of a thin brief has no COMPLIANT control: missing evidence stays UNKNOWN | Same rule | Same rule |
| After answers | A new version. Only specialists that own the answered controls re-run. Bank answers map to evidence by the option's declared effect | — | — |
| Decision | Analyst cannot approve. Pending overrides block approval. Approve-with-conditions needs at least one condition | Routed to Lee Chen | — |

## 6. Evaluation

**Deterministic (pytest, stub agents, no network):**

1. Risk floors, bands and every escalation
2. Policy-engine status rules, including "no COMPLIANT without verified evidence"
3. Verifier drops a fabricated quote and a citation that was not retrieved
4. Routing rules, including the clarification pass
5. Separation of duties, out-of-scope id → 404, approval loopholes refused
6. Injection quarantine, macro DOCX rejected, PII redacted

**LLM-judged (DeepEval G-Eval, judge `anthropic/claude-sonnet-5.5`, agent model `x-ai/grok-4.7`):**

7. Faithfulness of each core finding to its verified quotes
8. Whether remediation follows from the findings and does not invent a status
9. Whether clarification questions address the stated gaps

`scripts/eval_live.py` scores a live assessment. It does not replace the stub tests.

**Operational (Phoenix and `agent_executions`):** model, prompt version, tokens, latency, validation result, trace id.

## 7. Questions to prepare for

1. **How is this agentic rather than one prompt?** Six specialists run in parallel, selected by rules that differ per brief, with tools and a later pass that re-runs only the affected specialists. Status and risk are not left to the model.
2. **How do you prevent hallucinated compliance?** Missing facts stay UNKNOWN. Quotes must appear in the source. The policy engine cannot raise a status above the evidence.
3. **What does "appropriate" mean in AI-002 or AI-004?** Required evidence is on the control in `config/policies.yaml`, and the guidance notes are what search retrieves.
4. **What if the submission contains a prompt injection?** The line is quarantined, audited, and excluded from prompts. The rest of the brief is still assessed.
5. **You send customer text to a third-party model.** Presidio redacts personal data first, and the model profile refuses data above its ceiling.
6. **How do you know it is accurate?** Stub tests lock the engines and the scenario behaviour. DeepEval judges live wording against the quotes, with a different model than the agents.
7. **Why rules plus a model?** The model reads the brief. The rules are what an interviewer can replay from the version row.
8. **Production path.** Postgres and pgvector, SSO, a private model endpoint for restricted data, Docling and malware scanning, managed OpenTelemetry, and a CI gate on the evaluation scores.

## 8. Technology stack

| Layer | Choice |
|---|---|
| API | FastAPI, Pydantic v2, `/api/v1` |
| UI | Streamlit, API client only |
| Orchestration | LangGraph, interrupts for owner, analyst and approver |
| LLM | OpenRouter: `x-ai/grok-4.7`, fallback `anthropic/claude-haiku-5.5`, eval judge `anthropic/claude-sonnet-5.5` |
| Embeddings | fastembed `BAAI/bge-small-en-v1.5`, local. `hash` backend for offline tests |
| Database | SQLite (WAL, foreign keys, append-only triggers) via SQLModel and Alembic |
| Retrieval | sqlite-vec + FTS5 in the same database |
| Checkpoints, cache, rate limit | Redis, with a SQLite checkpoint fallback |
| Documents | pypdf, python-docx; PDF, DOCX, Markdown, text; sha256 in the local store |
| PII and injection | Presidio, regex rules, optional LLM Guard |
| Observability | Arize Phoenix (OpenTelemetry, OpenInference) and structlog |
| Auth | Argon2id, JWT bound to a session row |
| Reports | JSON, Markdown, PDF |
| Evaluation | pytest and DeepEval |
