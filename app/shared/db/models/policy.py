"""Governance policies (versioned) and knowledge-base chunks (PRD governance_policies, policy_chunks)."""

from __future__ import annotations

from datetime import date
from typing import Any

from sqlalchemy import JSON, Column, UniqueConstraint
from sqlmodel import Field, SQLModel


class GovernancePolicy(SQLModel, table=True):
    __tablename__ = "governance_policies"
    __table_args__ = (UniqueConstraint("policy_code", "policy_version"),)

    id: int | None = Field(default=None, primary_key=True)
    policy_code: str = Field(index=True, max_length=16)
    policy_name: str = Field(max_length=128)
    category: str = Field(max_length=16)  # core | extension
    requirement: str
    description: str
    evaluation_criteria: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    required_evidence: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    severity: str = Field(max_length=16)
    applicability: str = Field(max_length=16)
    policy_version: str = Field(index=True, max_length=32)
    status: str = Field(default="active", max_length=16)  # active | superseded
    effective_from: date
    content_hash: str = Field(max_length=64)


class PolicyChunk(SQLModel, table=True):
    """Text unit of the policy knowledge base. Its embedding lives in the sqlite-vec
    table ``vec_policy_chunks`` and its text in the FTS5 table ``fts_policy_chunks``,
    both keyed by ``rowid``."""

    __tablename__ = "policy_chunks"

    rowid: int | None = Field(default=None, primary_key=True)
    chunk_id: str = Field(unique=True, max_length=96)  # e.g. AI-002@AI-POL-2026.2#criteria
    policy_code: str | None = Field(default=None, index=True, max_length=16)
    policy_version: str = Field(index=True, max_length=32)
    source: str = Field(max_length=64)  # policy | guidance:<doc>
    section: str = Field(max_length=128)
    chunk_text: str
    chunk_metadata: dict[str, Any] = Field(default_factory=dict, sa_column=Column("metadata", JSON, nullable=False))
    embedding_model: str = Field(max_length=64)
