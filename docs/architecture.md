# System architecture

Visual page: [architecture.html](architecture.html). Where this file and the design lock disagree, [design-lock.md](design-lock.md) section 0 (as built) wins.

## Overview

```mermaid
flowchart TB
    subgraph People["Acme users"]
        OW[Project owner]
        AN[Security analyst]
        AP[Governance approver]
        AD[Platform admin]
    end

    subgraph UI["Streamlit workspace :8501"]
        NAV[Pages registered from permissions]
    end

    subgraph API["FastAPI :8000"]
        MW[Request id · size limit · rate limit]
        AUTH[Argon2 · JWT bound to a session]
        RBAC[Role · department scope · assignment · separation of duties]
    end

    subgraph Graph["LangGraph assessment · one thread per assessment"]
        PRE[prepare]
        UND[understand]
        ORC[orchestrate R-01..R-09]
        SPEC[six specialists in parallel]
        EV[evidence and gap]
        POL[policy engine]
        RSK[risk agent]
        ENG[risk engine · sets AI-008]
        REP[report]
        PER[persist version n]
        OWN[owner_input]
        SEC[security_review]
        GOV[governance_decision]
        FIN[finalize]
    end

    KB[(Policy KB<br/>sqlite-vec + FTS5)]
    DB[(SQLite<br/>projects · versions · findings · audit_events)]
    REDIS[(Redis<br/>checkpoints · cache · rate limit)]
    PHX[Arize Phoenix]
    LLM[OpenRouter<br/>Grok 4.7 → Haiku fallback]

    People --> UI --> MW --> AUTH --> RBAC --> PRE
    PRE --> UND --> ORC --> SPEC --> EV --> POL --> RSK --> ENG --> REP --> PER
    PER -->|questions open| OWN
    PER -->|no open questions| SEC
    OWN -->|answered| PRE
    OWN -->|skip| SEC
    SEC -->|complete| GOV
    SEC -->|request info| OWN
    SEC -->|rerun| PRE
    GOV -->|decision| FIN
    GOV -->|request info| OWN
    GOV -->|further review| SEC
    SPEC --> KB
    UND --> LLM
    SPEC --> LLM
    EV --> LLM
    RSK --> LLM
    REP --> LLM
    PER --> DB
    AUTH --> DB
    Graph --> REDIS
    Graph -.-> PHX
```

## What one assessment does

1. **Prepare** builds the source corpus from the form and uploaded documents. Injection lines are quarantined, secrets are blocked, and Presidio redacts personal data before any model sees the text.
2. **Understand** extracts a project profile. Every fact carries a verbatim quote.
3. **Orchestrate** is code. Rules R-01 to R-09 choose specialists and focus. A clarification pass adds R-09 and re-runs only specialists that own an answered control.
4. **Specialists** propose a status per control they own, citing policy chunks they retrieved and quotes from the submission.
5. **Evidence and gap** drafts questions. A verifier drops any quote that is not in the submission and any citation the agent did not retrieve.
6. **Policy engine** sets each status from verified evidence only. Missing information is `UNKNOWN`.
7. **Risk agent** proposes D, B, A and E. **Risk engine** applies floors, computes the score and band, raises ESC-001 to ESC-005, and sets AI-008.
8. **Report** writes the summary and remediation. It cannot change a status or the score.
9. **Persist** writes immutable version n, then the graph pauses: `owner_input` when questions are open, otherwise `security_review`.
10. People resume the graph through the API, which checks role, scope and separation of duties before `Command(resume=...)`.

## Specialists

| Agent | Controls |
|---|---|
| Privacy and data protection | AI-002, AI-013, AI-020 |
| Application security | AI-005, AI-009, AI-010, AI-011, AI-014 |
| AI governance | AI-001, AI-003, AI-007 |
| Vendor risk | AI-006, AI-015 |
| Logging and monitoring | AI-004, AI-017 |
| Model governance and evaluation | AI-012, AI-016, AI-018, AI-019 |

AI-008 is set by the risk engine, not by the governance agent. AI-015 belongs only to the vendor agent.

## Key decisions

| Decision | Why |
|---|---|
| Persist before the owner pause | The version someone answers against is stored and auditable |
| Quarantine an injected line and continue | One malicious line cannot stop the submitter's own assessment |
| Statuses and risk are code | Agents propose; rules decide; people approve |
| UI never touches the database | The API is the security boundary |
| Out-of-scope project ids return 404 | Existence of another department's project is not leaked |
