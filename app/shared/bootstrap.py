"""Start-up synchronisation: make the database reflect the declarative config
(RBAC policy, departments, policy framework, knowledge base). Idempotent - safe
on every boot. The catalogue is validated at load time and needs no table."""

from __future__ import annotations

import yaml
from sqlmodel import Session

from app.knowledge.ingest import sync_knowledge_base, sync_policies
from app.shared.catalogue import LoadedCatalogue
from app.shared.config import Settings
from app.shared.db.models import Department
from app.shared.rbac import RBACPolicy, sync_rbac


def sync_departments(session: Session, settings: Settings) -> int:
    spec = yaml.safe_load(settings.seed_users_path.read_text(encoding="utf-8"))
    for d in spec.get("departments", []):
        row = session.get(Department, d["code"]) or Department(code=d["code"], name=d["name"])
        row.name = d["name"]
        session.add(row)
    session.flush()
    return len(spec.get("departments", []))


def sync_all(session: Session, settings: Settings, rbac: RBACPolicy, loaded: LoadedCatalogue) -> dict[str, int]:
    sync_rbac(session, rbac)
    counts = {"roles": len(rbac.roles), "departments": sync_departments(session, settings),
              "policies": sync_policies(session), "agents": len(loaded.catalogue.agents)}
    kb = sync_knowledge_base(session)
    counts["kb_chunks"] = int(kb["chunks"])
    session.commit()
    return counts
