"""Sync the policy framework into the database and (re)build the knowledge base.

* ``governance_policies`` is versioned: a changed policies.yaml with a new
  policy_version adds rows and marks the previous version superseded; earlier
  assessments keep pointing at the version they were assessed against.
* Chunks: per control - requirement, evaluation criteria, required evidence -
  plus each section of the guidance standards in config/knowledge. Each chunk
  is embedded locally and indexed in sqlite-vec (semantic) and FTS5 (keyword).
* Idempotent: rebuilt only when the policies, guidance or embedding model change.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import sqlite_vec
from sqlalchemy import text
from sqlmodel import Session, col, select

from app.knowledge.embeddings import get_embedder
from app.shared.config import get_settings
from app.shared.db.models import GovernancePolicy, PolicyChunk
from app.shared.observability.logging import get_logger
from app.shared.policy import Control, PolicyFramework, get_policy_framework, load_policy_framework

log = get_logger(__name__)
_APPLIES = re.compile(r"Applies to ((?:AI-\d{3}(?:,\s*|\s+and\s+)?)+)")


@dataclass
class _Chunk:
    chunk_id: str
    policy_code: str | None
    source: str
    section: str
    text: str
    metadata: dict[str, object] = field(default_factory=dict)


def sync_policies(session: Session) -> int:
    framework, content_hash = load_policy_framework(get_settings().policies_path)
    existing = {(p.policy_code, p.policy_version): p for p in session.exec(select(GovernancePolicy)).all()}
    for c in framework.controls:
        row = existing.get((c.code, framework.policy_version))
        if row is None:
            row = GovernancePolicy(policy_code=c.code, policy_name=c.name, category=c.category,
                                   requirement=c.requirement, description=c.description,
                                   severity=c.severity, applicability=c.applicability,
                                   policy_version=framework.policy_version,
                                   effective_from=framework.effective_from, content_hash=content_hash)
        row.evaluation_criteria = list(c.evaluation_criteria)
        row.required_evidence = [e.model_dump() for e in c.required_evidence]
        row.status = "active"
        session.add(row)
    for (_code, version), row in existing.items():
        if version != framework.policy_version and row.status != "superseded":
            row.status = "superseded"
            session.add(row)
    session.flush()
    return len(framework.controls)


def _control_chunks(c: Control, version: str) -> list[_Chunk]:
    base = f"{c.code}@{version}"
    meta = {"controls": [c.code], "category": c.category, "severity": c.severity}
    evidence_lines = []
    for e in c.required_evidence:
        line = f"- {e.label} ({'mandatory' if e.mandatory else 'recommended'})"
        if e.question:
            line += f". Question: {e.question} Answers: " + "; ".join(f"{o.text} [{o.effect}]" for o in e.options)
        evidence_lines.append(line)
    return [
        _Chunk(f"{base}#requirement", c.code, "policy", "Requirement",
               f"{c.code} {c.name}. Requirement: {c.requirement} {c.description}", meta),
        _Chunk(f"{base}#criteria", c.code, "policy", "Evaluation criteria",
               f"{c.code} {c.name} - evaluation criteria:\n" + "\n".join(f"- {x}" for x in c.evaluation_criteria),
               meta),
        _Chunk(f"{base}#evidence", c.code, "policy", "Required evidence",
               f"{c.code} {c.name} - required evidence:\n" + "\n".join(evidence_lines), meta),
    ]


def _guidance_chunks(path: Path, version: str) -> list[_Chunk]:
    raw = path.read_text(encoding="utf-8")
    title = raw.splitlines()[0].lstrip("# ").strip()
    m = _APPLIES.search(raw)
    controls = re.findall(r"AI-\d{3}", m.group(1)) if m else []
    chunks: list[_Chunk] = []
    for i, part in enumerate(re.split(r"\n(?=## )", raw)):
        heading = part.splitlines()[0].lstrip("# ").strip() if part.strip() else f"part {i}"
        body = part.strip()
        if len(body) < 40:
            continue
        chunks.append(_Chunk(f"{path.stem}@{version}#{i}", None, f"guidance:{path.stem}", f"{title} - {heading}",
                             body, {"controls": controls, "document": title}))
    return chunks


def _kb_hash(framework: PolicyFramework, files: list[Path], model: str) -> str:
    h = hashlib.sha256(framework.model_dump_json().encode())
    for f in files:
        h.update(f.read_bytes())
    h.update(model.encode())
    return h.hexdigest()


def sync_knowledge_base(session: Session, *, force: bool = False) -> dict[str, int | bool]:
    s = get_settings()
    framework = get_policy_framework()
    embedder = get_embedder()
    files = sorted(s.knowledge_dir.glob("*.md"))
    kb_hash = _kb_hash(framework, files, embedder.name)
    version = framework.policy_version

    current = session.exec(select(PolicyChunk).where(PolicyChunk.policy_version == version).limit(1)).first()
    if current and current.chunk_metadata.get("kb_hash") == kb_hash and not force:
        return {"rebuilt": False, "chunks": len(session.exec(select(PolicyChunk.rowid).where(
            PolicyChunk.policy_version == version)).all())}

    chunks = [ch for c in framework.controls for ch in _control_chunks(c, version)]
    for f in files:
        chunks.extend(_guidance_chunks(f, version))

    old = session.exec(select(PolicyChunk).where(PolicyChunk.policy_version == version)).all()
    old_ids = [c.rowid for c in old]
    if old_ids:
        params = [{"r": r} for r in old_ids]  # bound parameters, never string-built SQL
        session.execute(text("DELETE FROM vec_policy_chunks WHERE rowid = :r"), params)
        session.execute(text("DELETE FROM fts_policy_chunks WHERE rowid = :r"), params)
        for c in old:
            session.delete(c)
        session.flush()

    vectors = embedder.embed_passages([c.text for c in chunks])
    for ch, vec in zip(chunks, vectors, strict=True):
        row = PolicyChunk(chunk_id=ch.chunk_id, policy_code=ch.policy_code, policy_version=version,
                          source=ch.source, section=ch.section, chunk_text=ch.text,
                          chunk_metadata={**ch.metadata, "kb_hash": kb_hash}, embedding_model=embedder.name)
        session.add(row)
        session.flush()
        session.execute(text("INSERT INTO vec_policy_chunks(rowid, embedding) VALUES (:r, :e)"),
                        {"r": row.rowid, "e": sqlite_vec.serialize_float32(vec)})
        session.execute(text("INSERT INTO fts_policy_chunks(rowid, chunk_text, policy_code) VALUES (:r, :t, :c)"),
                        {"r": row.rowid, "t": ch.text, "c": ch.policy_code or ""})
    session.flush()
    log.info("knowledge_base.rebuilt", chunks=len(chunks), model=embedder.name, policy_version=version)
    return {"rebuilt": True, "chunks": len(chunks)}


def chunk_ids_for_version(session: Session, version: str) -> list[str]:
    return list(session.exec(select(PolicyChunk.chunk_id).where(col(PolicyChunk.policy_version) == version)).all())


__all__ = ["chunk_ids_for_version", "json", "sync_knowledge_base", "sync_policies"]
