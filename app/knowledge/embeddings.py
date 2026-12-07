"""Local text embeddings. Policy text and queries never leave Acme to be embedded.

* ``fastembed`` (default): BAAI/bge-small-en-v1.5 via ONNX on CPU, 384 dims.
* ``hash``: deterministic feature hashing, for tests and offline CI (no download).
"""

from __future__ import annotations

import hashlib
import math
import re
import threading
from functools import lru_cache
from typing import Protocol

from app.shared.config import get_settings
from app.shared.db.triggers import EMBEDDING_DIM


class Embedder(Protocol):
    name: str

    def embed_passages(self, texts: list[str]) -> list[list[float]]: ...
    def embed_query(self, text: str) -> list[float]: ...


class FastEmbedEmbedder:
    def __init__(self, model_name: str) -> None:
        self.name = model_name
        self._model = None
        self._lock = threading.Lock()

    def _get(self):  # type: ignore[no-untyped-def]
        if self._model is None:
            with self._lock:
                if self._model is None:
                    from fastembed import TextEmbedding

                    self._model = TextEmbedding(model_name=self.name)
        return self._model

    def embed_passages(self, texts: list[str]) -> list[list[float]]:
        return [v.tolist() for v in self._get().passage_embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        return next(iter(self._get().query_embed([text]))).tolist()


class HashEmbedder:
    name = "hash-384"
    _token = re.compile(r"[a-z0-9]+")

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * EMBEDDING_DIM
        for tok in self._token.findall(text.lower()):
            h = int(hashlib.md5(tok.encode(), usedforsecurity=False).hexdigest(), 16)
            v[h % EMBEDDING_DIM] += 1.0 if (h >> 8) & 1 else -1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def embed_passages(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


@lru_cache
def get_embedder() -> Embedder:
    s = get_settings()
    return HashEmbedder() if s.embedding_backend == "hash" else FastEmbedEmbedder(s.embedding_model)
