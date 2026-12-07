# Acme AI Security & Compliance Analyst

**This repository is a local demo.** It is a working prototype of an agentic assessment platform for a case study, not a production deployment. Authentication, the database, the model endpoint and the shared demo password are all local. Do not point it at real customer data.

The platform takes a proposed AI application, assesses it against Acme policies **AI-001 to AI-020**, and walks the result through a project owner, a security analyst and a governance approver. Agents analyse and recommend. Deterministic code sets statuses, computes risk and enforces security. People decide.

Scenarios A, B and C are example briefs you can submit in one click. They are test inputs, not the product.

| Document | What it is |
|---|---|
| [docs/architecture.html](docs/architecture.html) | The same diagrams, as a visual page |
| [docs/architecture.md](docs/architecture.md) | Short architecture note |
| [docs/design-lock.md](docs/design-lock.md) | Locked design. Section 0 is what was actually built |
| [docs/requirements-traceability.md](docs/requirements-traceability.md) | Brief requirement to component to screen |

---

## 1. Set up the demo

You need macOS or Linux, [uv](https://docs.astral.sh/uv/) and Python 3.12. uv installs the Python version for you. Redis is optional; see below.

### 1.1 Clone and enter the project

```bash
git clone https://github.com/ahmedashfaq850/cyber_emerging_technologies_case_study.git
cd cyber_emerging_technologies_case_study
```

### 1.2 Create `.env`

```bash
cp .env.example .env
```

Edit `.env` and set two values before you seed the database:

| Variable | What to put |
|---|---|
| `JWT_SECRET` | A random string of at least 32 characters. This signs login tokens. |
| `SEED_DEMO_PASSWORD` | The password for **every** demo user. At least 12 characters, with upper and lower case, a digit and a symbol. It must not contain a username such as `admin` or `ahmed`. Example: `Acme-Demo-2026!` |
| `OPENROUTER_API_KEY` | Your OpenRouter key, if you want live model calls. Leave it empty to run offline (next section). |

`.env` is gitignored. Do not commit it.

Offline demo, no model key and no network calls from the agents:

```bash
LLM_MODE=stub
EMBEDDING_BACKEND=hash
```

Live demo, real agents:

```bash
LLM_MODE=live
EMBEDDING_BACKEND=fastembed
```

`live` is the default in `.env.example`. A live assessment calls OpenRouter (`x-ai/grok-4.7`, falling back to `anthropic/claude-haiku-5.5`) and takes several minutes.

### 1.3 Install, create the database, and seed it

One command installs dependencies, applies the Alembic migrations and loads departments, policies, the knowledge base and the demo users:

```bash
make setup
```

That is the same as:

```bash
uv sync --all-extras          # dependencies, including dev tools
uv run alembic upgrade head   # create data/acme.db
uv run python -m scripts.seed # departments, policies, knowledge, users
```

`make setup` reads `SEED_DEMO_PASSWORD` from `.env` and sets that password on every demo user. If you change the password later, run `uv run python -m scripts.seed` again.

The SQLite database is `data/acme.db`. It is created on first migration. Graph checkpoints prefer Redis and fall back to `data/checkpoints.db` when Redis has no RediSearch module, which is normal for a Homebrew Redis. The demo still runs.

### 1.4 Start the application

Open a terminal for each process. Redis and Phoenix are optional for clicking through the UI. The API and the UI are required.

```bash
# optional — cache, rate limit, graph checkpoints
brew install redis
make redis
```

```bash
# optional — agent traces
make phoenix          # http://127.0.0.1:6006
```

```bash
make api              # http://127.0.0.1:8000/docs
```

```bash
make ui               # http://127.0.0.1:8501
```

Or the whole stack in Docker:

```bash
make docker-up
```

Sign in at [http://127.0.0.1:8501](http://127.0.0.1:8501). The first paint is a gray loading skeleton for a few seconds, then the sign-in form appears. The username is the short name in the table below (`grace.owner`), not the email address. The password is the `SEED_DEMO_PASSWORD` you put in `.env`. Five wrong passwords lock that account for 15 minutes. An admin can unlock it under Users & Access.

### 1.5 Demo users

All seven accounts share `SEED_DEMO_PASSWORD`. They exist only so you can walk the four roles.

| Username | Name | Role | Department | Use this account to |
|---|---|---|---|---|
| `admin` | Priya Raman | Platform admin | Platform Engineering | Manage users, scopes, policies, the catalogue and the audit trail. Cannot approve a case. Findings only through audited break-glass. |
| `ahmed.owner` | Ahmed Khan | Project owner | Customer Support | Submit **scenario A** (Customer Support Assistant) and answer clarification questions. |
| `grace.owner` | Grace Okafor | Project owner | Security Operations | Submit **scenario B** (Internal Security Assistant). A project owner can only submit for their own department. |
| `hana.owner` | Hana Suzuki | Project owner | Human Resources | Submit **scenario C** (Automated Employee Decisions). |
| `sam.analyst` | Sam Patel | Security analyst | Cybersecurity & AI Governance | Review Customer Support, Human Resources and Finance. That is Ahmed's case and Hana's case. |
| `lee.analyst` | Lee Chen | Security analyst | Cybersecurity & AI Governance | Review Security Operations only. That is Grace's case. |
| `mei.approver` | Mei Tanaka | Governance approver | Cybersecurity & AI Governance | Record the final decision for all four business departments. Cannot approve a case she submitted or reviewed. |

A suggested pass:

1. Sign in as `ahmed.owner`. Open **New assessment**, choose **Scenario A**, save the draft, then submit.
2. When the case reaches **Needs info**, answer the questions or skip them. Skipping leaves those controls `UNKNOWN`.
3. Sign out. Sign in as `sam.analyst`, open the case, comment, and complete the security review.
4. Sign in as `mei.approver` and approve, approve with conditions, or reject.

Repeat with `grace.owner` → `lee.analyst` → `mei.approver` for scenario B, and `hana.owner` → `sam.analyst` → `mei.approver` for scenario C.

There is no seeded project owner in Finance. `sam.analyst` can still review a Finance project if one is assigned.

---

## 2. The problem

Acme's Cybersecurity & AI Governance team receives AI proposals from every department: a support assistant, an internal security assistant, an HR promotion recommender, and anything else a team wants to deploy. Today that review is a document passed between people. Evidence is incomplete, the same control is judged differently each time, and there is no record of which model said what, or of who approved it.

The platform is the review, not another chatbot. A project owner submits a brief. Specialist agents read it against versioned policies and cite the submission. Rules, not the model, decide whether a control is met. A score and a set of escalation rules decide whether a person must look again. The owner fills gaps. An analyst reviews. A different person approves. Every pass is a new immutable version, and every action is on a hash-chained audit trail.

Two layers of security sit on top of each other:

- **Layer 1** protects this platform: sign-in, roles, department scope, upload checks, injection and PII handling, egress control, audit.
- **Layer 2** is the assessment the agents write about the submitted application. They judge what the brief says. They cannot prove the described controls exist. That limit is stated on the report.

---

## 3. Technologies and frameworks

| Layer | Choice in this demo | Production path noted in the design |
|---|---|---|
| UI | Streamlit. It calls the API only and never opens the database | Next.js |
| API | FastAPI, Pydantic v2, `/api/v1` | same |
| Workflow | LangGraph. One thread per assessment, `interrupt()` for owner, analyst and approver | same |
| Models | OpenRouter. Primary `x-ai/grok-4.7`, fallback `anthropic/claude-haiku-5.5`. Evaluation judge `anthropic/claude-sonnet-5.5` | a private model endpoint for restricted data |
| Embeddings | fastembed `BAAI/bge-small-en-v1.5`, local. `hash` backend for tests | — |
| Database | SQLite (WAL, foreign keys, triggers) via SQLModel and Alembic | PostgreSQL |
| Search | sqlite-vec plus FTS5 in that same database | pgvector |
| Checkpoints, cache, rate limit | Redis when it is available; SQLite checkpoint fallback | Redis |
| Documents | PDF, DOCX, MD, TXT via pypdf and python-docx. Stored by sha256 | Docling, object storage, malware scan |
| Guardrails | Presidio (`en_core_web_lg`), injection rules, secret scan. Optional LLM Guard | same |
| Auth | Argon2id passwords, JWT bound to a session row, lockout | Entra ID |
| Traces | Arize Phoenix, OpenTelemetry, structlog | a managed collector |
| Reports | JSON, Markdown, PDF | same |
| Tests | pytest. DeepEval for a stored live version (`scripts/eval_live.py`) | same |

---

## 4. Key deliverables

1. **A workspace for four roles.** Project owner, security analyst, governance approver, platform admin. The UI hides pages the caller cannot use. The API enforces the same rules, and an out-of-scope project id returns 404.
2. **An assessment of any brief**, plus one-click scenarios A, B and C. Uploads are PDF, DOCX, Markdown or text.
3. **Twenty controls, AI-001 to AI-020**, with versioned policy text, required evidence and a clarification question bank.
4. **A LangGraph of specialist agents.** Understanding, six control specialists, evidence and gaps, a risk proposal and a report. Each agent has one job, allow-listed read-only tools, a versioned prompt and a schema.
5. **Deterministic engines.** The policy engine sets the status. The risk engine sets the score, the band, escalations ESC-001 to ESC-005, and AI-008. The report agent cannot change either.
6. **Evidence you can check.** A finding cites a verbatim quote from the brief, a document or an owner answer, and a policy chunk the agent actually retrieved. Anything else is dropped.
7. **Human review on a stored version.** The owner answers after version n is written. Answers start version n+1 and re-run only the specialists that own those controls. The analyst can comment, propose an override (stored beside the AI finding, never over it) and request more information. The approver decides. Critical non-compliant findings block a plain approval.
8. **Records.** Immutable assessment versions. Hash-chained `audit_events`. A catalogue entry and model card for this platform itself, checked against AI-001 to AI-008.
9. **This demo's operating guide, architecture page and traceability matrix.**

---

## 5. Architecture

The diagrams below match [docs/architecture.html](docs/architecture.html). Pink in that page is an LLM step. Blue is deterministic code. A diamond or a pause is a person.

### 5.1 System flow

Four roles use the Streamlit workspace. The workspace talks only to the FastAPI gateway. The gateway authenticates, authorises by department and assignment, validates uploads, quarantines injection, redacts personal data and applies an egress policy. Only then does the assessment graph run. Redacted prompts go to OpenRouter. Policy text stays in the local knowledge base. Traces go to Phoenix. Versions and the audit trail go to SQLite.

```mermaid
flowchart LR
    subgraph people [People]
        OW[Project owner]
        AN[Security analyst]
        AP[Governance approver]
        AD[Admin]
    end

    subgraph workspace [Workspace]
        UI[Streamlit<br/>role pages, API only]
    end

    subgraph gateway [Secure gateway]
        AUTH[AuthN JWT session lockout]
        AUTHZ[AuthZ role department assignment]
        SCAN[Validate and scan]
        GUARD[Injection and PII guards]
        EGRESS[Egress policy]
    end

    subgraph engine [Assessment engine]
        GRAPH[LangGraph assessment graph]
    end

    subgraph shared [Shared services]
        OR[OpenRouter<br/>Grok 4.7 then Haiku]
        KB[(Policy knowledge base<br/>sqlite-vec and FTS5)]
        PHX[Arize Phoenix]
        DB[(SQLite<br/>versions findings audit)]
        RD[(Redis<br/>checkpoints cache)]
        UP[(Upload store<br/>sha256 extracted text)]
    end

    people --> UI -->|JWT| AUTH --> AUTHZ --> SCAN --> GUARD --> EGRESS --> GRAPH
    GRAPH -->|redacted prompt| OR
    GRAPH -->|cited chunks| KB
    GRAPH --> DB
    GRAPH --> RD
    GRAPH -.-> PHX
    SCAN --> UP
```

Layer 1 is everything to the left of the model call: it protects this platform. Layer 2 is the graph's judgement of the submitted application.

### 5.2 Assessment graph

One thread per assessment. Specialists run in parallel, and only the ones a routing rule selects are called. Engines run after the specialists, in order. Persist writes version n **before** anyone is asked a question. An answer starts again at Prepare and produces version n+1, re-running only the specialists that own the answered controls.

```mermaid
flowchart TB
    PRE[Prepare<br/>sanitise and scan] --> UND[Understanding<br/>facts and quotes]
    UND --> ORC[Orchestrator<br/>route by profile]
    ORC --> PRIV[Privacy and data<br/>AI-002 AI-013 AI-020]
    ORC --> SEC[Application security<br/>AI-005 AI-009 AI-010 AI-011 AI-014]
    ORC --> GOV[AI governance<br/>AI-001 AI-003 AI-007]
    ORC --> VEN[Vendor risk<br/>AI-006 AI-015]
    ORC --> LOG[Logging and monitoring<br/>AI-004 AI-017]
    ORC --> MOD[Model governance<br/>AI-012 AI-016 AI-018 AI-019]
    KB[(Policy KB<br/>control id plus semantic)] --> PRIV & SEC & GOV & VEN & LOG & MOD
    PRIV & SEC & GOV & VEN & LOG & MOD --> EV[Evidence and gap<br/>verify and find gaps]
    EV --> POL[Policy engine<br/>statuses by rule]
    POL --> RSK[Risk agent<br/>proposes D B A E]
    RSK --> ENG[Risk engine<br/>score and AI-008]
    ENG --> REP[Report agent<br/>summary and actions]
    REP --> PER[Persist<br/>version n and audit]
    PER --> Q{Open questions?}
    Q -->|yes| OWN[Owner answers<br/>NEEDS_INFO]
    Q -->|no or owner skips| REV[Analyst review]
    OWN -->|answered| PRE
    OWN -->|skip| REV
    REV --> APR[Approver]
    APR --> FIN[Final decision]
    REV -->|request info| OWN
    APR -->|request info| OWN
```

AI-008 is not one of the governance agent's controls. The risk engine sets it: `UNKNOWN` and review required when the case is High, Critical, or has any escalation; otherwise `NOT_APPLICABLE`.

### 5.3 Every agent passes the same six controls

The platform is itself an AI system. Its agents are registered in `catalogue.yaml` (owner, model profile, allowed tools, prompt version, output schema) and checked against AI-001 to AI-008 the same way a submitted app is.

```mermaid
flowchart LR
    IN[Untrusted input<br/>fenced and redacted] --> AG[Agent<br/>allow-listed tools only]
    AG --> SCH[Schema check<br/>retry then fallback model]
    SCH --> VER[Evidence verifier<br/>quote and citation exist]
    VER --> ST[Status rules<br/>no evidence means UNKNOWN]
    ST --> REC[Record<br/>span execution audit]
```

A quote that is not a verbatim substring of the submission, a document or an owner answer is dropped. A policy chunk id the agent did not retrieve is dropped. A claim left with no verified evidence cannot be `COMPLIANT`.

### 5.4 Assessments are versioned, never overwritten

```mermaid
flowchart LR
    D[DRAFT] --> S[SUBMITTED] --> A[ANALYSING] --> SR[SECURITY REVIEW] --> GR[GOVERNANCE REVIEW]
    A -->|gaps| NI[NEEDS INFO]
    NI -->|answers, version plus 1| A
    SR -->|request info| NI
    GR -->|request info| NI
    GR --> OK[APPROVED]
    GR --> COND[APPROVED WITH CONDITIONS]
    GR --> NO[REJECTED]
```

Each pass writes a new `assessment_versions` row with its own findings, evidence, agent metadata and reviews. Database triggers reject updates and deletes on versions, findings, evidence, reviews and audit events. A `FAILED` state, when agent retries are exhausted, returns the case to an analyst with the error. It never becomes a silent default.

### 5.5 From sign-in to a decision

1. **Sign in.** Argon2 password. The JWT is bound to a live session row. Role, department and permissions are reloaded from the database on every request, so a revoked role takes effect at once.
2. **Submit.** The owner fills the structured form and attaches PDF, DOCX, MD or TXT, or starts from scenario A, B or C. The project stays `DRAFT` until it is submitted.
3. **Prepare.** The gateway checks schema and size, rejects macro-bearing or mismatched files, extracts text, scans for injection and secrets, and redacts personal data with Presidio. An injected line is quarantined and the run continues. A project id and `ASSESSMENT-2026-NNNN` are issued. An analyst in the department's scope is assigned.
4. **Understand.** The understanding agent turns the brief into a profile: data types, provider, autonomy, oversight, exposure. Each fact carries the verbatim quote it came from.
5. **Route.** Rules pick specialists. An external provider selects vendor risk. Employee or customer data selects privacy and governance. Autonomy selects extra security checks.
6. **Analyse.** Specialists run in parallel. Each retrieves its controls' policy text from the local knowledge base, by control id and by semantic search, and returns findings that cite both a policy chunk and a quote.
7. **Verify and find gaps.** The evidence agent compares findings with required evidence, flags gaps and contradictions, and drafts multiple-choice questions. A deterministic verifier drops any quote or citation that does not exist.
8. **Decide statuses.** `COMPLIANT` and `PARTIALLY_COMPLIANT` need verified evidence. `NON_COMPLIANT` needs evidence of a violation. `NOT_APPLICABLE` needs a matching applicability rule. Anything else is `UNKNOWN`. AI-008 is not set here.
9. **Score risk.** The risk agent proposes D, B, A and E. The risk engine clamps them against floors, computes `(D+B+A+E)/16×100`, applies escalation rules, and sets AI-008.
10. **Report and persist.** The report agent writes the executive summary, gaps, remediation and deployment prerequisites from the fixed findings. It cannot change a status. Persist writes version n before anyone is asked a question. Exports are JSON, Markdown and PDF.
11. **Clarify.** If questions are still open, the graph pauses on that stored version (`NEEDS_INFO`). The owner answers or skips. Answers become evidence. Only specialists that own the answered controls re-run, and version n+1 is written. Skipped answers stay `UNKNOWN`.
12. **Security review.** The assigned analyst comments, challenges a finding, adds remediation, requests information, or marks the review complete.
13. **Governance decision.** An approver who did not submit or review the project approves, approves with conditions, rejects, requests information, or sends it back for more review. Critical open findings block approval. The owner is notified. The decision is audited.

### 5.6 Four roles

A caller never gains access by editing an id in the URL. Every project query is filtered by ownership, department scope or assignment before it runs. An out-of-scope id returns 404, so the existence of the project is not leaked.

| Capability | Admin | Project owner | Security analyst | Governance approver |
|---|---|---|---|---|
| Submit, edit project | yes | own department | no | no |
| View projects | metadata, all | own and own department | scope and assigned | scope and awaiting decision |
| View findings and evidence | audited break-glass reason | own | scope | scope |
| Start or re-run assessment | yes | own | assigned | no |
| Answer questions, add evidence | yes | own | assigned | scope |
| Comment, recommend remediation | yes | no | yes | yes |
| Request info or further review | yes | no | yes | yes |
| Propose a status override | no | no | proposes | accepts or rejects |
| Approve or reject | no | no | no | not their own, and not one they reviewed |
| Users, roles, departments | yes | no | no | no |
| Policy versions, agent config | yes | no | no | no |
| Audit log | all | no | scope | scope |
| Export report | yes | own | assigned | assigned |

Nobody, including admin, can edit or delete an audit row or a past assessment version.

### 5.7 Ten agents

No agent can write to the database, change a policy, change a status after the policy engine, or approve anything. Persistence is a graph node written in code.

| Agent | Kind | Controls | Reads | Returns |
|---|---|---|---|---|
| Orchestrator | rules | routing for all | the profile | agent plan and control set |
| Use-case understanding | LLM | the submission | submission and documents | project profile and quotes |
| Privacy and data protection | LLM | AI-002, AI-013, AI-020 | policy search, profile | control findings |
| Application security | LLM | AI-005, AI-009, AI-010, AI-011, AI-014 | policy search, profile | control findings |
| AI governance | LLM | AI-001, AI-003, AI-007 | policy search, profile | control findings |
| Vendor risk | LLM | AI-006, AI-015 | policy search, vendor register | control findings |
| Logging and monitoring | LLM | AI-004, AI-017 | policy search, profile | control findings |
| Model governance and evaluation | LLM | AI-012, AI-016, AI-018, AI-019 | policy search, profile | control findings |
| Evidence and gap analysis | LLM, then a verifier | every applicable control | findings, evidence index | gaps, contradictions, questions |
| Risk assessment | LLM, then the engine | AI-008, set by the engine | profile, findings | proposed D, B, A, E; the engine sets the score and AI-008 |
| Recommendation and report | LLM | all, read only | final findings, risk | summary, remediation, prerequisites |

The orchestrator is counted in the ten. Understanding, the six specialists, evidence, and the report are the model calls. Risk is a model proposal followed by code.

### 5.8 Risk

The score never replaces a control status. A control can be `UNKNOWN` on a High case.

Score = `(D + B + A + E) / 16 × 100`.

| Level | D data | B impact | A autonomy | E exposure |
|---|---|---|---|---|
| 1 | public | low | informational only | internal, no integrations |
| 2 | internal | moderate | drafts, a human acts | internal integrations |
| 3 | confidential | high | primary input to decisions | third-party AI or APIs |
| 4 | restricted | critical | acts autonomously | customer or public facing |

Bands: 25–39 Low, 40–59 Medium, 60–79 High, 80–100 Critical. The thresholds are prototype assumptions, versioned in `config/risk.yaml`.

| Rule | When it fires |
|---|---|
| ESC-001 | Decisions about employment, credit or individuals. Mandatory governance review, tier at least High. |
| ESC-002 | Confidential or restricted data sent to an external provider without verified masking and a DPA. |
| ESC-003 | Third-party AI provider not assessed. Vendor review required. |
| ESC-004 | Any critical-severity `NON_COMPLIANT` finding. Approval is blocked until it is resolved. |
| ESC-005 | Autonomy level 4. Additional security review. |

Worked examples the engines are tested against. A live model run can land on a different score inside the same band, because the risk agent proposes the dimension levels and the engine only applies floors.

| Scenario | Expected |
|---|---|
| A, customer support assistant | D3 B2 A2 E3 = 62.5 High. ESC-002 and ESC-003 while answers are still open. |
| B, internal security assistant | D4 B3 A2 E2 = 68.8 High. Privileged log access. |
| C, HR promotions | D3 B4 A3 E1 = 68.8 High. ESC-001, mandatory review. |

---

## 6. Repository map

```
├── catalogue.yaml              # this system's own AI registry
├── config/
│   ├── policies.yaml           # AI-001..AI-020, evidence, question bank
│   ├── knowledge/*.md          # guidance indexed into the knowledge base
│   ├── risk.yaml               # bands, dimensions, escalations
│   ├── rbac.yaml               # four roles
│   └── seed_users.yaml         # departments and demo users, no passwords
├── app/
│   ├── assessment/             # graph, agents, engines, verifier, report
│   ├── knowledge/              # embeddings, ingestion, hybrid search
│   ├── projects/               # scope, uploads, templates A/B/C
│   ├── api/                    # routes, auth dependencies
│   └── shared/                 # auth, audit, guardrails, database, settings
├── ui/                         # Streamlit client
├── scripts/seed.py             # load demo data
├── scripts/eval_live.py        # DeepEval a stored live version
├── tests/
└── docs/
```

---

## 7. Checks

```bash
make check       # ruff and pytest, stub agents, no network
make typecheck   # mypy app
```

To score a stored live assessment with a different judge model from the one that wrote the findings:

```bash
uv run python scripts/eval_live.py          # latest scenario A for ahmed.owner
uv run python scripts/eval_live.py <id>     # a specific assessment
```
