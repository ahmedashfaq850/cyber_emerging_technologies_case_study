"""Versioned prompt loading.

Prompts live as files in each domain's ``prompts/`` folder, named
``<name>.v<N>.md``. The loader returns the text plus a version tag and content
hash, which the orchestrator records on every agent run - so any output can be
traced to the exact prompt that produced it.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.shared.errors import ConfigurationError

_VERSION_RE = re.compile(r"^(?P<name>[a-z0-9_]+)\.v(?P<version>\d+)\.md$")


@dataclass(frozen=True)
class Prompt:
    name: str
    version: int
    text: str
    sha256: str

    @property
    def tag(self) -> str:
        return f"{self.name}.v{self.version}#{self.sha256[:8]}"


@lru_cache(maxsize=128)
def load_prompt(prompts_dir: Path, name: str, version: int | None = None) -> Prompt:
    """Load ``name`` at ``version`` (default: highest version present)."""
    candidates: dict[int, Path] = {}
    for path in prompts_dir.glob(f"{name}.v*.md"):
        m = _VERSION_RE.match(path.name)
        if m and m["name"] == name:
            candidates[int(m["version"])] = path
    if not candidates:
        raise ConfigurationError(f"No prompt '{name}' in {prompts_dir}")
    chosen = version if version is not None else max(candidates)
    if chosen not in candidates:
        raise ConfigurationError(f"Prompt '{name}' v{chosen} not found in {prompts_dir}")
    text = candidates[chosen].read_text(encoding="utf-8")
    return Prompt(name, chosen, text, hashlib.sha256(text.encode()).hexdigest())
