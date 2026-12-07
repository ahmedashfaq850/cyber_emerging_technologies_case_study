"""JWT access tokens. Tokens carry identity only - permissions are resolved from
the database on every request, so role changes and revocations apply at once."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

import jwt

from app.shared.config import get_settings
from app.shared.db.models.base import utcnow
from app.shared.errors import AuthenticationError


@dataclass(frozen=True)
class IssuedToken:
    token: str
    jti: str
    expires_at: datetime


def issue_access_token(user_id: int) -> IssuedToken:
    s = get_settings()
    now = utcnow()
    expires = now + timedelta(minutes=s.access_token_ttl_minutes)
    jti = secrets.token_urlsafe(24)
    payload = {
        "sub": str(user_id),
        "jti": jti,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "iss": s.jwt_issuer,
        "typ": "access",
    }
    token = jwt.encode(payload, s.jwt_secret.get_secret_value(), algorithm=s.jwt_algorithm)
    return IssuedToken(token=token, jti=jti, expires_at=expires)


def decode_access_token(token: str) -> dict[str, str]:
    s = get_settings()
    try:
        claims = jwt.decode(
            token,
            s.jwt_secret.get_secret_value(),
            algorithms=[s.jwt_algorithm],  # pinned: blocks alg=none / alg confusion
            issuer=s.jwt_issuer,
            options={"require": ["sub", "jti", "exp", "iat", "iss"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthenticationError() from exc
    if claims.get("typ") != "access":
        raise AuthenticationError()
    return claims
