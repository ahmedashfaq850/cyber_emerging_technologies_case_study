"""Database-level protections and virtual tables that must exist in every environment.

Used by the Alembic migration and by the test fixtures so both enforce the same
rules. History is protected at the database level, not just in code: no role,
including admin, and no bug in a service can rewrite or delete it.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

# Tables that are append-only: no UPDATE and no DELETE, ever.
APPEND_ONLY_TABLES = (
    "audit_events",          # hash-chained audit trail (AI-004)
    "assessment_versions",   # PRD 12.3: never overwrite historical assessment results
    "assessment_findings",   # AI findings are immutable; humans add finding_overrides beside them
    "assessment_evidence",
    "assessment_reviews",    # reviewer decisions with identity and timestamp
)

EMBEDDING_DIM = 384  # BAAI/bge-small-en-v1.5 (the hash test backend uses the same size)


def _trigger_sql(table: str) -> list[str]:
    return [
        f"CREATE TRIGGER IF NOT EXISTS {table}_no_update BEFORE UPDATE ON {table} "
        f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;",
        f"CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table} "
        f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;",
    ]


PROTECTION_SQL = [stmt for t in APPEND_ONLY_TABLES for stmt in _trigger_sql(t)]
DROP_PROTECTION_SQL = [f"DROP TRIGGER IF EXISTS {t}_no_{op}" for t in APPEND_ONLY_TABLES for op in ("update", "delete")]

KNOWLEDGE_BASE_SQL = [
    # sqlite-vec: cosine KNN over chunk embeddings, rowid = policy_chunks.rowid
    f"CREATE VIRTUAL TABLE IF NOT EXISTS vec_policy_chunks USING vec0(embedding float[{EMBEDDING_DIM}] "
    "distance_metric=cosine)",
    # FTS5: BM25 keyword search over the same chunks
    "CREATE VIRTUAL TABLE IF NOT EXISTS fts_policy_chunks USING fts5(chunk_text, policy_code UNINDEXED, "
    "tokenize='porter unicode61')",
]
DROP_KNOWLEDGE_BASE_SQL = ["DROP TABLE IF EXISTS vec_policy_chunks", "DROP TABLE IF EXISTS fts_policy_chunks"]


def install_db_protections(connection: Connection) -> None:
    for statement in PROTECTION_SQL + KNOWLEDGE_BASE_SQL:
        connection.execute(text(statement))
