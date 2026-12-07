"""Deterministic evidence verifier - the guard against hallucinated evidence.

For every quote an agent returns:
  * it must be a verbatim substring (after whitespace/case normalisation) of a
    source the agent was given; if it is found under a different source id the
    reference is corrected, if it is found nowhere the quote is REJECTED;
  * it must be long enough to mean something (>= 12 characters).
For every policy citation: the chunk id must be one the agent actually retrieved.
Rejected items are kept on the record (status 'rejected') for transparency but
never count as evidence.
"""

from __future__ import annotations

import re
from typing import Any

_WS = re.compile(r"\s+")
_EDGE = " \t\n\"'“”‘’.,;:()[]"
MIN_QUOTE_CHARS = 12


def normalize(text: str) -> str:
    return _WS.sub(" ", text.replace("’", "'").replace("“", '"').replace("”", '"')).strip().lower()


def find_quote(quote: str, sources: dict[str, str], preferred: str | None = None) -> str | None:
    q = normalize(quote).strip(_EDGE)
    if len(q) < MIN_QUOTE_CHARS:
        return None
    order = ([preferred] if preferred in sources else []) + [k for k in sources if k != preferred]
    for ref in order:
        if q in normalize(sources[ref]):
            return ref
    return None


def verify_assessment(raw: dict[str, Any], sources: dict[str, str], retrieved: set[str]) -> dict[str, Any]:
    """Return a copy of one ControlAssessment dict with every quote and citation verified."""
    out = dict(raw)
    evidence: list[dict[str, Any]] = []
    for e in raw.get("evidence", []):
        ref = find_quote(e.get("quote", ""), sources, e.get("source_ref"))
        evidence.append({**e, "source_ref": ref or e.get("source_ref") or "unknown",
                         "status": "verified" if ref else "rejected"})
    out["evidence"] = evidence
    cites = raw.get("citations", []) or []
    out["citations"] = [c for c in cites if c in retrieved]
    out["rejected_citations"] = [c for c in cites if c not in retrieved]
    out["rejected_quotes"] = sum(1 for e in evidence if e["status"] == "rejected")
    return out
