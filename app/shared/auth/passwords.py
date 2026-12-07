"""Password hashing (Argon2id) and password policy."""

from __future__ import annotations

import re

from pwdlib import PasswordHash

from app.shared.config import get_settings
from app.shared.errors import ValidationFailedError

_hasher = PasswordHash.recommended()  # Argon2id
# Verified against when a username doesn't exist, so response time doesn't
# reveal which usernames are valid.
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    if hashed is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False
    try:
        return _hasher.verify(password, hashed)
    except Exception:  # malformed hash -> treat as mismatch, never crash login
        return False


def validate_password_strength(password: str, *, username: str | None = None) -> None:
    min_len = get_settings().password_min_length
    problems: list[str] = []
    if len(password) < min_len:
        problems.append(f"at least {min_len} characters")
    if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password):
        problems.append("upper- and lower-case letters")
    if not re.search(r"\d", password):
        problems.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        problems.append("a symbol")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if problems:
        raise ValidationFailedError("Password does not meet policy: " + ", ".join(problems) + ".")
