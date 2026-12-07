"""Hybrid policy retrieval - the read-only ``search_policy`` tool of the agents.

1. **Exact lookup** by control ID: every chunk of the requested controls (the
   authoritative text an agent must cite).
2. **Semantic search** (sqlite-vec cosine KNN) and **keyword search** (FTS5
   BM25) for supporting guidance, filtered by metadata to the active policy
   version and to guidance that applies to the requested controls.
3. Results are fused with Reciprocal Rank Fusion. Each chunk keeps its ID so
   findings can cite it, and the verifier can check the citation was retrieved.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import sqlite_vec
from sqlalchemy import text
from sqlmodel import Session, col, select

from app.knowledge.embeddings import get_embedder
from app.shared.db.models import PolicyChunk
from app.shared.policy import get_policy_framework

_RRF_K = 60


@dataclass(frozen=True)
class RetrievedChunk:
    chunk_id: str
    policy_code: str | None
    section: str
    text: str
    score: float
    via: str  # exact | hybrid


def _fts_query(query: str) -> str:
    terms = [t for t in re.findall(r"[A-Za-z0-9]{3,}", query.lower())][:12]
    return " OR ".join(f'"{t}"' for t in terms)


def search_policy(session: Session, control_codes: list[str], query: str, *, k: int = 6) -> list[RetrievedChunk]:
    version = get_policy_framework().policy_version
    out: dict[str, RetrievedChunk] = {}

    exact = session.exec(select(PolicyChunk).where(col(PolicyChunk.policy_code).in_(control_codes),
                                                   PolicyChunk.policy_version == version)
                         .order_by(col(PolicyChunk.rowid))).all()
    for c in exact:
        out[c.chunk_id] = RetrievedChunk(c.chunk_id, c.policy_code, c.section, c.chunk_text, 1.0, "exact")

    # Candidate guidance chunks: active version, applies to one of the requested controls.
    guidance = session.exec(select(PolicyChunk).where(PolicyChunk.policy_version == version,
                                                      col(PolicyChunk.policy_code).is_(None))).all()
    allowed = {c.rowid: c for c in guidance
               if not control_codes or set(c.chunk_metadata.get("controls", [])) & set(control_codes)}
    if not allowed or not query.strip():
        return list(out.values())

    qvec = sqlite_vec.serialize_float32(get_embedder().embed_query(query))
    sem = session.execute(text("SELECT rowid FROM vec_policy_chunks WHERE embedding MATCH :q AND k = :k "
                               "ORDER BY distance"), {"q": qvec, "k": 50}).all()
    sem_rank = [r[0] for r in sem if r[0] in allowed]
    kw_rank: list[int] = []
    fq = _fts_query(query)
    if fq:
        kw = session.execute(text("SELECT rowid FROM fts_policy_chunks WHERE fts_policy_chunks MATCH :q "
                                  "ORDER BY bm25(fts_policy_chunks) LIMIT 50"), {"q": fq}).all()
        kw_rank = [r[0] for r in kw if r[0] in allowed]

    fused: dict[int, float] = {}
    for ranking in (sem_rank, kw_rank):
        for pos, rowid in enumerate(ranking):
            fused[rowid] = fused.get(rowid, 0.0) + 1.0 / (_RRF_K + pos + 1)
    for rowid, score in sorted(fused.items(), key=lambda x: -x[1])[:k]:
        c = allowed[rowid]
        out[c.chunk_id] = RetrievedChunk(c.chunk_id, None, c.section, c.chunk_text, round(score, 4), "hybrid")
    return list(out.values())
