"""Seed the database: RBAC policy, departments, policy framework, knowledge base and demo users
(with their review scopes).

Idempotent. Existing users are left untouched unless --reset-passwords is given.

    uv run python -m scripts.seed [--reset-passwords]
"""

from __future__ import annotations

import argparse
import sys

import yaml
from sqlmodel import Session, select

from app.shared.auth.passwords import hash_password, validate_password_strength
from app.shared.bootstrap import sync_all
from app.shared.catalogue import get_catalogue
from app.shared.config import get_settings
from app.shared.db import get_engine
from app.shared.db.models import Role, User, UserRole, UserScope
from app.shared.errors import AppError
from app.shared.rbac import get_rbac_policy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reset-passwords", action="store_true", help="reset demo users to SEED_DEMO_PASSWORD")
    args = parser.parse_args()

    settings = get_settings()
    if settings.is_production:
        print("Refusing to seed demo users outside local/test environments.", file=sys.stderr)
        return 1
    if settings.seed_demo_password is None:
        print("SEED_DEMO_PASSWORD is not set in .env", file=sys.stderr)
        return 1
    password = settings.seed_demo_password.get_secret_value()

    with Session(get_engine()) as session:
        counts = sync_all(session, settings, get_rbac_policy(), get_catalogue())
        print(f"Synced: {counts}")

        roles = {r.name: r for r in session.exec(select(Role)).all()}
        spec = yaml.safe_load(settings.seed_users_path.read_text(encoding="utf-8"))
        created, reset = 0, 0
        for item in spec["users"]:
            try:
                validate_password_strength(password, username=item["username"])
            except AppError as exc:
                print(f"SEED_DEMO_PASSWORD rejected: {exc.message}", file=sys.stderr)
                return 1
            user = session.exec(select(User).where(User.username == item["username"])).first()
            if user is None:
                user = User(username=item["username"], email=item["email"], full_name=item["full_name"],
                            department=item["department"], hashed_password=hash_password(password))
                session.add(user)
                session.flush()
                for role_name in item["roles"]:
                    session.add(UserRole(user_id=user.id, role_id=roles[role_name].id))  # type: ignore[arg-type]
                for dept in item.get("scopes", []):
                    session.add(UserScope(user_id=user.id, department_code=dept))  # type: ignore[arg-type]
                created += 1
            elif args.reset_passwords:
                user.hashed_password = hash_password(password)
                user.failed_login_attempts, user.locked_until = 0, None
                session.add(user)
                reset += 1
        session.commit()
        print(f"Demo users: {created} created, {reset} reset, {len(spec['users'])} defined.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
