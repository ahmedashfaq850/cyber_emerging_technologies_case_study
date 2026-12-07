# Acme AI Security & Compliance Analyst

A multi-agent system that assesses **any proposed AI application** against Acme's AI
governance policies (core **AI-001 → AI-008** from the brief, extensions **AI-009 → AI-020**),
explains every finding with verified evidence, asks the project owner for what is missing,
and hands a reviewed, versioned assessment to a security analyst and a governance approver.

The brief's three use cases (A customer-support summariser, B internal security assistant,
C automated employee decisions) are built-in **example inputs**, not the product.

**Core principle:** agents analyse and recommend; deterministic code sets statuses, computes
risk and enforces security; people decide.

| Who | Does what |
|---|---|
| Project owner | Submits a use case (form, scenario template, design documents), answers clarification questions, reads results and remediation |
| Security analyst | Reviews findings and evidence, proposes overrides, adds remediation, requests information, completes the security review |
| Governance approver | Decides overrides and approves, approves with conditions, rejects or returns the assessment |
| Platform admin | Users, roles, review scopes, assignments, policies, catalogue, audit; reads findings only through audited break-glass |

See [docs/design-lock.md](docs/design-lock.md) (design and as-built decisions),
[docs/architecture.html](docs/architecture.html) (flow diagrams) and
[docs/requirements-traceability.md](docs/requirements-traceability.md).

---

## How an assessment works

```
submit ─▶ prepare ─▶ understand ─▶ orchestrate ─▶ 6 specialists in parallel ─▶ evidence & gaps
      ─▶ policy engine ─▶ risk agent ─▶ risk engine ─▶ report ─▶ persist version N
      ─▶ NEEDS_INFO (owner answers → only affected specialists re-run → version N+1)
      ─▶ SECURITY_REVIEW (analyst) ─▶ GOVERNANCE_REVIEW (approver) ─▶ decision
```

1. **Prepare** builds the sanitised source corpus: form fields, uploaded documents, owner answers.
   Prompt-injection lines are quarantined, secrets blocked, personal data redacted (Presidio),
   before any model sees the text.
2. **Understand** (LLM) extracts a project profile; every fact carries a verbatim quote.
3. **Orchestrate** (rules R-01..R-09) picks the specialist agents and their focus.
4. **Specialists** (privacy, application security, governance, vendor, logging, model governance)
   each own a fixed set of controls, retrieve policy text with hybrid search (sqlite-vec + FTS5),
   and propose a status with quotes.
5. **Verifier** (code) rejects any quote that is not in the submission and any citation the
   agent did not retrieve.
6. **Policy engine** (code) sets each status from verified evidence only. Missing information is
   `UNKNOWN`, never compliant. `NON_COMPLIANT` needs a verified violation quote.
7. **Risk engine** (code) applies floors to the agent's D/B/A/E proposal, computes the score and
   band, and raises escalations ESC-001..005 (ESC-004 blocks approval).
8. **Report** (LLM) writes the summary and remediation; it cannot change statuses or risk.

Each pass is an immutable **version**. Human overrides are stored beside AI findings, never over them.

---

## Quick start (local)

Prerequisites: [uv](https://docs.astral.sh/uv/), Redis 8 (`brew install redis`), Python 3.12 (uv installs it).

```bash
cp .env.example .env        # set JWT_SECRET, OPENROUTER_API_KEY, SEED_DEMO_PASSWORD
make setup                  # install deps, migrate, seed departments/policies/knowledge base/users
```

Run each in its own terminal:

```bash
make phoenix   # tracing UI      http://127.0.0.1:6006
make api       # API + Swagger   http://127.0.0.1:8000/docs
make ui        # workspace       http://127.0.0.1:8501
```

Offline / no API key: set `LLM_MODE=stub` (deterministic agents) and `EMBEDDING_BACKEND=hash`.

### Demo users

All share the password set in `SEED_DEMO_PASSWORD` (defined in `config/seed_users.yaml`).

| Username | Role | Department / review scope |
|---|---|---|
| `ahmed.owner` | Project owner | Customer Support (scenario A) |
| `grace.owner` | Project owner | Security Operations (scenario B) |
| `hana.owner` | Project owner | Human Resources (scenario C) |
| `sam.analyst` | Security analyst | reviews Customer Support, HR, Finance |
| `lee.analyst` | Security analyst | reviews Security Operations |
| `mei.approver` | Governance approver | reviews all four business departments |
| `admin` | Platform admin | identities, scopes, assignments, policies |

**Try it:** sign in as `ahmed.owner` → *New assessment* → *Scenario A* → *Save draft* → *Submit*.
Answer the questions, then sign in as `sam.analyst` to review and `mei.approver` to decide.

---

## Project structure

```
├── catalogue.yaml              # this system's own AI registry: owner, agents, models, vendors (validated at start-up)
├── config/
│   ├── policies.yaml           # AI-001..AI-020: criteria, required evidence, clarification question bank
│   ├── knowledge/*.md          # guidance documents indexed into the knowledge base
│   ├── risk.yaml               # risk bands, dimensions, escalation rules
│   ├── rbac.yaml               # 4 roles, least-privilege permissions
│   └── seed_users.yaml         # departments, demo users and review scopes (no passwords)
├── app/
│   ├── assessment/             # the multi-agent assessment
│   │   ├── graph.py            # LangGraph workflow, interrupts for owner / analyst / approver
│   │   ├── agents.py           # agent wrappers: inputs, verification, question rules
│   │   ├── llm.py              # governed runner: catalogue, prompt, egress, retries/fallback, audit, spans
│   │   ├── policy_engine.py    # deterministic status rules
│   │   ├── risk_engine.py      # floors, score, bands, escalations, AI-008
│   │   ├── verifier.py         # quote and citation verification
│   │   ├── routing.py          # orchestrator rules R-01..R-09
│   │   ├── persistence.py      # immutable versions, findings, evidence, questions
│   │   ├── service.py          # start / resume / retry, background workers
│   │   ├── report.py           # JSON / Markdown / PDF export
│   │   ├── stubs.py            # deterministic offline agents (tests)
│   │   └── prompts/*.v1.md     # versioned prompts
│   ├── knowledge/              # embeddings, ingestion, hybrid search
│   ├── projects/               # data scope (IDOR-safe), upload intake, submission, assignment
│   ├── api/                    # HTTP layer: deps (authZ), DTOs, routes
│   └── shared/                 # auth, rbac, audit (hash chain), guardrails, llm, db, observability
├── ui/                         # Streamlit, API-only client, permission-driven navigation
├── tests/                      # unit, API security, workflow, guardrail tests
└── docs/
```

## Security controls (summary)

* **Access:** Argon2 + revocable JWT sessions, lockout, rate limits; permissions on every route;
  data scope by department/assignment (out-of-scope IDs return 404); separation of duties
  (submitter never reviews, analyst ≠ approver, security reviewer cannot approve).
* **AI inputs:** upload allow-list by extension and magic bytes, macro/encrypted documents
  rejected, injection quarantine, secret scanning, PII redaction, untrusted content fenced in prompts.
* **AI outputs:** Pydantic-validated schemas, verified quotes and citations, secret-leak scan,
  deterministic statuses and risk, no agent can write data or approve.
* **Records:** append-only DB triggers on versions, findings, evidence, reviews and audit;
  hash-chained audit trail with verification; every agent call recorded with model, prompt
  hash, tokens and trace id.

## Quality gates

```bash
make check      # ruff + tests (stub agents, no network)
make typecheck  # mypy
```
