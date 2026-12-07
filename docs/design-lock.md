# Design lock: AI Security & Compliance Analyst

Status: **LOCKED 2026-12-07**. Source: *Agentic AI Security & Compliance Governance Platform* PRD (Case Study.pdf, sections 1–22).
Visual version: [architecture.html](architecture.html). Any change to this file needs an explicit decision from the project owner.

Core principle (PRD §22): **AI agents analyse and recommend. Deterministic services enforce security, set statuses and calculate risk. Humans make the final decision.**

---

## 0. As built (2026-12-07): changes made during implementation

These decisions refine the lock below. Where a later section disagrees, this section wins.

| Topic | Locked | As built | Why |
|---|---|---|---|
| Clarification gate | Gate node before the policy engine | Every pass runs to `persist` first, so each pass is a stored version; `persist` then routes to `owner_input` (interrupt) or `security_review` | Every version the owner answers against is reproducible and auditable |
| Injection in input | Guardrail block -> FAILED | The offending line is **quarantined** (replaced by a marker), recorded as a guardrail event and audit event, and the run continues | One malicious line must not let a submitter stop their own assessment |
| AI-015 owner | Security and vendor agents | Vendor agent only (catalogue requires exactly one owner per control) | Unambiguous ownership, enforced at start-up |
| AI-008 | Governance agent, qualitative | Set by the risk engine: UNKNOWN + `review_required` when High/Critical or any escalation, else NOT_APPLICABLE; satisfied by the recorded governance decision | Deterministic; the decision record is the evidence |
| Tables | `assessments` = version row; `audit_logs` | `assessments` (case + LangGraph thread) and `assessment_versions` (immutable result); `audit_events` | Separates the mutable workflow state from immutable results |
| Routing rules | `config/routing.yaml` | `app/assessment/routing.py`, rules R-01..R-09, unit-tested | Rules are code paths with tests; names are recorded in each version's plan |
| Answers -> evidence | Answers stored as evidence | Bank questions keep their option list; each option has a declared effect (supports / partial / violates / unknown) that maps to evidence deterministically. Free-text answers become an `answer:<id>` source the specialists can quote | No LLM judgement between an owner's answer and its effect |
| Approval rules | ESC-004 blocks approval | Also: plain *approve* is refused while any effective NON_COMPLIANT remains; pending overrides must be decided first; *approve with conditions* needs at least one condition (each becomes a P1 remediation action) | Closes obvious approval loopholes |
| Admin findings | Not visible | Visible only via `POST /assessments/{id}/break-glass` with a 20+ character reason; audited and the approver is notified | Emergency access without a standing privilege |
| Offline mode | - | `LLM_MODE=stub` runs deterministic stub agents with the same schemas; used by the test suite | CI without network or cost |

**Graph as built:** `prepare -> understand -> orchestrate -> [specialists via Send] -> evidence_gap -> policy_engine -> risk_agent -> risk_engine -> report -> persist -> owner_input | security_review -> governance_decision -> finalize`. `owner_input` resumes with `answered` (new pass, only specialists that own answered controls re-run) or `skip`. `security_review` resumes with `complete`, `request_info` or `rerun`. `governance_decision` resumes with a final decision, `request_info` or `further_review`.

## 1. Scope

The product assesses **any** submitted AI use-case brief (free text + structured form + documents) against Acme policies AI-001..AI-020 and produces a cited, versioned assessment that goes through security review and governance approval.
Scenarios A (customer support assistant), B (internal security assistant) and C (automated employee decisions) are **test inputs and one-click templates**, not applications we build.

Two security layers (PRD §2):
- **Layer 1:** this platform's own security: authN, RBAC, data-level scoping, guardrails, audit.
- **Layer 2:** the agents' assessment of the submitted application. It evaluates *described* controls; it cannot verify they exist (this caveat is shown on every report).

## 2. Stack (locked)

| Layer | Choice | PRD alternative (production path) |
|---|---|---|
| UI | Streamlit, talks to the API only | Next.js + TS + Tailwind |
| API | FastAPI, Pydantic v2, `/api/v1` | same |
| Orchestration | LangGraph 1.x + LangChain 1.x | same |
| LLM | OpenRouter: `x-ai/grok-4.7` primary, `anthropic/claude-haiku-5.5` fallback, `anthropic/claude-sonnet-5.5` eval judge | OpenAI API |
| Embeddings | fastembed `BAAI/bge-small-en-v1.5`, local | OpenAI embeddings |
| Relational DB | SQLite (WAL, FKs, triggers) via SQLModel + Alembic | PostgreSQL |
| Vector + keyword | sqlite-vec + FTS5 in the same DB | pgvector |
| Checkpoints, cache, rate limit | Redis 8 (langgraph-checkpoint-redis, slowapi); SQLite/memory fallback | same |
| Documents | pypdf, python-docx; PDF/DOCX/MD/TXT; local store with sha256 | Docling + object storage + ClamAV |
| PII / injection | Presidio (`en_core_web_lg`), regex rules PI-001..008, optional LLM Guard | same |
| Observability | Arize Phoenix (OTel, OpenInference) + structlog | LangSmith |
| Auth | Argon2id + JWT HS256 bound to a session row | Entra ID SSO, RS256 |
| Reports | JSON, Markdown, PDF (fpdf2) | same |
| Evals | pytest + DeepEval + golden scenarios | same |

## 3. Roles (exactly four, PRD §3)

`admin`, `project_owner`, `security_analyst`, `governance_approver`. The earlier `auditor` and support/secops roles are removed.

| Capability | Admin | Owner | Analyst | Approver |
|---|---|---|---|---|
| Submit / edit project | yes | own | no | no |
| View projects | metadata, all | own + own dept | scope + assigned | scope + awaiting approval |
| View findings / evidence | only with audited reason | own | scope | scope |
| Start / re-run assessment | yes | own | assigned | no |
| Answer questions / add evidence | yes | own | assigned | scope |
| Comment, recommend remediation | yes | no | yes | yes |
| Request info / further review | yes | no | yes | yes |
| Override finding status | no | no | propose | accept / reject |
| Approve / reject | **no** | no | no | yes, not own, not reviewed by them |
| Users, roles, departments, scopes | yes | no | no | no |
| Policy versions, agent config | yes | no | no | no |
| Audit logs | all | no | scope | scope |
| Export report | yes | own | assigned | assigned |

Data-level rules (PRD §4.3):
- Every project query is built through one `scoped_projects(principal)` query function. An out-of-scope ID returns **404**.
- **Scope** means `user_scopes(user_id, department_id)` plus `project_assignments`.
- **Separation of duties:**
  - The approver cannot be the submitter, business owner or assigned analyst of that project.
  - The owner never approves.
  - Admin never approves.
- **Admin "break-glass" read of findings** requires a reason, which is written to the audit log.

## 4. Lifecycle

`DRAFT → SUBMITTED → ANALYSING → (NEEDS_INFO ⇄ ANALYSING)* → SECURITY_REVIEW → GOVERNANCE_REVIEW → APPROVED | APPROVED_WITH_CONDITIONS | REJECTED`. `FAILED` is reached when agent retries are exhausted; it routes to the analyst.

- From SECURITY_REVIEW or GOVERNANCE_REVIEW, "request info" goes to NEEDS_INFO, and "require further review" goes back to SECURITY_REVIEW.
- Every graph pass that reaches *Persist* creates a new `assessments` row (`assessment_version` n). Earlier versions are immutable (DB triggers).
- Assessment ID format: `ASSESSMENT-YYYY-NNNN`.

## 5. Assessment graph (LangGraph, one thread per assessment, `thread_id = assessment_ref`)

| # | Node | Kind | Output |
|---|---|---|---|
| 1 | `intake` | code | Validates the submission and documents, extracts text, runs injection/secret scan and Presidio redaction. A guardrail **block** stops the assessment with FAILED and a reason. |
| 2 | `understand` | LLM | `ProjectProfile`. Every field carries `value` + `quotes[]` + `source_ref`. Not stated means `null`, never guessed. |
| 3 | `orchestrate` | code | `AgentPlan`: which specialists and controls apply, plus routing reasons (rules R-01..R-xx in `config/routing.yaml`). |
| 4 | specialists ×6 | LLM, parallel (`Send`) | `ControlFinding[]` per assigned control. |
| 5 | `evidence_gap` | LLM + code verifier | Verified findings, gaps, contradictions, confidence, `ClarificationQuestion[]`. |
| 6 | `clarification_gate` | code + `interrupt()` | Critical gaps and rounds < 2 → NEEDS_INFO; resume with answers or skip. Answers are stored as evidence (`source=clarification`), and only affected specialists re-run. |
| 7 | `policy_engine` | code | Final status per control (rules in §6). |
| 8 | `risk_agent` | LLM | Proposed D/B/A/E levels with reasons. |
| 9 | `risk_engine` | code | Clamp to hard floors, compute score, band, escalations, AI-008. |
| 10 | `report` | LLM | Executive summary, remediation priorities, deployment prerequisites. It cannot alter statuses or risk (schema has no such fields). |
| 11 | `persist` | code | Writes the version, findings, evidence, remediation and agent executions, plus an audit event. |
| 12 | `security_review` | `interrupt()` | Resume payload: complete, request info, or overrides proposed. |
| 13 | `governance_decision` | `interrupt()` | Resume payload: approve, approve with conditions, reject, request info, or further review. |
| 14 | `finalize` | code | Records the decision, notifies the owner, writes audit. |

The graph runs in a background worker thread (FastAPI lifespan-managed executor). The UI polls `GET /assessments/{id}` for status plus per-agent progress.

### Specialists and controls

| Agent | Controls |
|---|---|
| Privacy & data protection | AI-002, AI-013, AI-020 |
| Application security | AI-005, AI-009, AI-010, AI-011, AI-014, AI-015 |
| AI governance | AI-001, AI-003, AI-007, AI-008 (qualitative; AI-008 status is set by the risk engine) |
| Vendor risk | AI-006, AI-015 (invoked only if an external provider or integration is detected; otherwise AI-006 = NOT_APPLICABLE by rule) |
| Logging & monitoring | AI-004, AI-017 |
| Model governance & evaluation | AI-012, AI-016, AI-018, AI-019 |

AI-001..008 are always evaluated and drive the headline. AI-009..020 are reported in a separate "extended controls" section.

### Per-agent controls (every LLM node)

Each LLM agent is registered in `catalogue.yaml` with: owner, purpose, model profile, allowed tools, prompt file + version, output schema and max data classification.

At runtime, each agent call goes through these steps:
1. Untrusted content is fenced (`<untrusted_submission>` delimiters, with instructions telling the model never to follow embedded instructions) and has already been PII-redacted.
2. The agent has read-only tools only: `search_policy(control_ids, query)`, `get_profile()`, and `get_vendor(name)` for the vendor agent.
3. Structured output is validated with Pydantic. On failure it is retried up to 2 times, then the fallback model is used, then the node is marked FAILED.
4. A deterministic verifier checks every evidence quote: it must be a normalised substring of its `source_ref` text, or it is dropped. Every `policy_chunk_id` must be in that agent's retrieved set, or it is dropped.
5. The `agent_executions` row records: model, prompt version + sha256, tokens, latency, retries, validation result and trace ID. One Phoenix span and one audit event are written per call.

## 6. Status rules (policy engine)

The engine works from the agent's proposed status and the verified evidence.
- **COMPLIANT** requires ≥1 verified *supporting* evidence item covering the control's mandatory evidence items (from `governance_policies.required_evidence`). Partial coverage becomes PARTIALLY_COMPLIANT.
- **PARTIALLY_COMPLIANT** requires ≥1 verified supporting item plus ≥1 identified gap.
- **NON_COMPLIANT** requires ≥1 verified evidence item showing a violation, for example a stated "all employees can access all customer records".
- **NOT_APPLICABLE** only when a deterministic applicability rule matches (e.g. AI-006 when no third-party AI or service is used). The explanation is stored.
- **UNKNOWN** in all other cases. Missing information is never compliance.
- **Contradictions** (two verified quotes that conflict) give at best PARTIALLY_COMPLIANT and raise a clarification question.
- **Confidence** = mandatory-evidence coverage: High ≥ 0.8, Medium ≥ 0.4, otherwise Low. It is shown separately from status.
- **Completeness score** (share of controls not UNKNOWN) is shown separately from risk.

## 7. Risk method (PRD §11)

Score = (D + B + A + E) / 16 × 100. Bands: 25–39 Low, 40–59 Medium, 60–79 High, 80–100 Critical. Thresholds live in `config/risk.yaml` (versioned).

| Level | D data | B impact | A autonomy | E exposure |
|---|---|---|---|---|
| 1 | public | low | informational | internal, no integrations |
| 2 | internal | moderate | drafts; a human acts | internal integrations |
| 3 | confidential (PII, employee, financial) | high | primary input to decisions | third-party AI / APIs |
| 4 | restricted (security logs, credentials, special category) | critical | autonomous actions | customer / public facing |

Hard floors are deterministic and override the agent's proposal:
- PII or customer data → D ≥ 3
- employment, credit or decisions about individuals → B ≥ 3
- external LLM → E ≥ 3
- autonomous actions → A = 4

Escalation rules (independent of score):
- **ESC-001:** employment, credit or decisions about individuals → mandatory AI-008 additional governance review; tier is at least High.
- **ESC-002:** confidential or restricted data sent to an external provider without verified masking/encryption and DPA → escalation; AI-002 cannot be COMPLIANT.
- **ESC-003:** external AI provider without a completed vendor assessment → vendor review required.
- **ESC-004:** any critical-severity NON_COMPLIANT finding → approve and approve-with-conditions are **blocked by the API** until it is resolved (via a new version or an accepted override).
- **ESC-005:** autonomy level 4 → additional security review.

AI-008 status:
- NON_COMPLIANT if any escalation applies and no additional review record exists.
- UNKNOWN if the risk factors are unknown.
- COMPLIANT only when a high-risk review is recorded (governance decision on a High/Critical assessment).
- Before the decision the report shows "Review required".

High and Critical assessments cannot reach GOVERNANCE_REVIEW without a completed SECURITY_REVIEW.

Expected scenario outcomes (golden tests):

| Scenario | D | B | A | E | Score | Tier | Escalations / expected behaviour |
|---|---|---|---|---|---|---|---|
| A | 3 | 2 | 2 | 3 | 62.5 | High | ESC-002, ESC-003; clarification asked for auth, record access, encryption, vendor assessment, training use |
| B | 4 | 3 | 2 | 2 | 68.8 | High | privileged access, logging and oversight evaluated |
| C | 3 | 4 | 3 | 1 | 68.8 | High | ESC-001; AI-003 flagged for lack of meaningful human decision; AI-008 review required |

## 8. Human review

- AI findings are **immutable**. An analyst challenge creates a `finding_overrides` row: proposed status, justification and analyst ID. The approver accepts or rejects it. The report shows both the AI status and the effective status.
- Comments, evidence requests, remediation recommendations and decisions are stored in `assessment_reviews` / `remediation_actions`. Each records reviewer ID, timestamp, assessment version and conditions.
- Every resume of the graph is authorised by the API, which checks role, scope and SoD, before calling `Command(resume=...)`.

## 9. Data model

**Kept and adapted:**
- users (+ department_id)
- roles, permissions, role_permissions, user_roles (+ assigned_by, assigned_at)
- auth_sessions
- guardrail_events
- audit_events, renamed to audit_logs. It gains resource_type, resource_id, source_ip. The hash chain and append-only triggers stay.

**New:**
- departments
- user_scopes
- projects
- project_data_profiles
- project_documents
- project_assignments
- governance_policies (versioned, with required_evidence and evaluation_criteria JSON)
- policy_chunks (plus `vec_policy_chunks` and `fts_policy_chunks` virtual tables)
- assessments (version row)
- assessment_findings
- assessment_evidence
- finding_overrides
- clarification_requests
- assessment_reviews
- remediation_actions
- notifications
- agent_executions (replaces agent_runs)

**Removed:** policy_requirements, agent_records and human_reviews (superseded). Alembic gets a fresh baseline migration, since nothing has been released.

Immutability triggers: audit_logs, assessments once persisted, assessment_findings, assessment_evidence.

## 10. API (`/api/v1`) as built

- **auth:** `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/change-password`
- **users:** `GET|POST /users`, `PATCH /users/{id}`, `PUT /users/{id}/roles`, `PUT /users/{id}/scopes`, `POST /users/{id}/unlock`, `POST /users/{id}/reset-password`, `GET /roles`, `GET /departments`
- **projects:** `GET /projects/templates`, `GET|POST /projects`, `GET|PATCH /projects/{id}`, `POST /projects/{id}/documents`, `POST /projects/{id}/submit` (assigns reviewers and starts the assessment), `POST /projects/{id}/assessments` (re-assessment), `PUT /projects/{id}/assignments`
- **assessments:** `GET /assessments/{id}` (status, progress, caller capabilities), `GET /assessments/{id}/versions`, `GET /assessments/{id}/versions/{n}`, `GET /assessments/{id}/executions`, `GET /assessments/{id}/reviews`, `POST /assessments/{id}/break-glass`, `POST /assessments/{id}/retry`
- **clarification:** `GET /assessments/{id}/clarifications`, `POST /assessments/{id}/clarifications/answers`
- **review:** `POST /assessments/{id}/comments`, `POST /assessments/{id}/request-info`, `POST /assessments/{id}/overrides`, `POST /assessments/{id}/overrides/{oid}/decision`, `POST /assessments/{id}/remediation`, `POST /assessments/{id}/security-review` (`complete` | `rerun`)
- **governance:** `POST /assessments/{id}/decision` (`approve` | `approve_with_conditions` | `reject` | `further_review`)
- **policies:** `GET /policies`, `GET /policies/versions`, `GET /policies/search`, `GET /policies/{code}`, `POST /policies/sync`
- **catalogue:** `GET /catalogue`, `GET /catalogue/model-card`, `GET /catalogue/agents/{id}`, `GET /catalogue/compliance-warnings`
- **reporting:** `GET /assessments/{id}/report?format=json|md|pdf`, `GET /audit/events`, `GET /audit/verify`, `GET /dashboard/summary`, `GET /notifications`, `POST /notifications/{id}/read`
- **health:** `GET /health/live`, `GET /health/ready`

Errors use one format, `{error:{code,message,request_id,details}}`. An object outside the caller's data scope is 404, never 403.

## 11. Guardrails (PRD §14)

**Input:**
- field validation and size caps
- file allow-list by extension **and** magic bytes, 10 MB limit
- DOCX with `vbaProject` is rejected; encrypted PDFs are rejected
- extracted text is scanned for injection (PI rules plus optional LLM Guard) and for secrets
- Presidio redaction before any LLM call
- an injection *finding* in a document is recorded as evidence for AI-010 and quarantined from prompts. It does not crash the run.

**LLM:**
- keys only in `.env` / server
- timeouts, rate limits, model allow-list from catalogue
- egress policy: data classification vs model-profile ceiling

**Agent:** read-only tools, no DB writes, schema-validated outputs, no approval capability.

**Output:**
- every finding references an existing policy ID and version
- unsupported claims are downgraded
- secret-leak scan
- the report separates facts (quoted) from assumptions
- system prompts are never returned

## 12. Observability and audit (PRD §13)

- **Audit:** every user action (login success/fail, project CRUD, upload, assessment start, evidence, comment, override, decision, role change, policy change) and every agent execution. Each event records actor, resource and request ID.
- **Phoenix:** one trace per assessment; spans per node and per LLM call.
- **No raw prompts in logs:** only references and redacted text.
- **Retention:** configured in settings and documented (prototype: audit 7 years, traces 30 days).

## 13. UI (Streamlit, PRD §15)

| Role | Pages |
|---|---|
| Owner | My projects, New assessment (form + templates A/B/C + uploads), Requests for info, Results & remediation |
| Analyst | Assigned assessments, Pending reviews, High-risk findings, Control matrix + evidence viewer, Comments/overrides |
| Approver | Pending approvals, High-risk applications, Decision panel (conditions), Governance history |
| Admin | Overview, Users/roles/scopes, Policies & versions, Agents (catalogue), Audit log, System health |

All roles get the dashboard, notifications and account page.

## 14. Code layout as built

- `app/assessment/`: `graph.py` (LangGraph), `agents.py` (agent wrappers + verification), `llm.py` (governed runner), `stubs.py` (offline agents), `schemas.py`, `sources.py`, `verifier.py`, `routing.py`, `policy_engine.py`, `risk_engine.py`, `persistence.py`, `service.py` (lifecycle, worker pool), `views.py`, `report.py`, `prompts/*.v1.md`, `MODEL_CARD.md`
- `app/knowledge/`: embeddings, ingest (policies + guidance into sqlite-vec and FTS5), hybrid search
- `app/projects/`: access (data scope), intake (upload validation), service, templates (scenarios A/B/C)
- `app/api/v1/routes/`: auth, users, projects, assessments, policies, catalogue, audit, dashboard, notifications, health
- `config/`: `policies.yaml`, `knowledge/*.md`, `risk.yaml`, `rbac.yaml`, `seed_users.yaml`; `catalogue.yaml` at the root
- `ui/`: Streamlit pages: dashboard, new assessment, projects, assessment detail, policies, AI catalogue, audit trail, users & access, account

**Seed users:** admin (platform), ahmed.owner (Customer Support), grace.owner (Security Operations), hana.owner (Human Resources), sam.analyst (scopes: Customer Support, HR, Finance), lee.analyst (scope: Security Operations), mei.approver (all four business departments).

## 15. Test plan (PRD §19)

- **Unit:**
  - risk engine (floors, bands, every escalation)
  - policy engine (every status rule)
  - verifier (fabricated quote and citation dropped)
  - routing rules
  - SoD rules
- **API security:**
  - full role × endpoint matrix
  - IDOR (another department's project ID → 404)
  - self-approval, analyst-approves-own-review, approval with critical open finding → refused
  - history mutation → trigger error
- **Guardrails:** injection in description and in an uploaded DOCX, macro DOCX, PII redaction, invalid agent output → retry then fallback.
- **Golden scenarios A/B/C:** expected tier and escalations, plus expected status *ranges* per control. LLM stubbed for determinism in CI; live run is an opt-in marker.
- **Evals (DeepEval, live):**
  - policy-mapping accuracy
  - evidence faithfulness / hallucination rate
  - clarification relevance
  - status consistency across 3 runs
  - latency
