from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Principal:
    """The authenticated caller, as seen by services and agents."""

    user_id: int
    username: str
    full_name: str
    department: str
    roles: frozenset[str]
    permissions: frozenset[str]
    session_jti: str
    must_change_password: bool = False
    extra: dict[str, str] = field(default_factory=dict)

    def has(self, permission: str) -> bool:
        return permission in self.permissions

    def has_any_role(self, roles: list[str] | set[str]) -> bool:
        return bool(self.roles & set(roles))
