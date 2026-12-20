"""Create an initial admin locally; no default credentials or public registration."""

import argparse
from getpass import getpass
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.security import hash_password
from app.core.config import Settings
from app.core.database import build_engine
from app.models import AuditEvent, User
from app.schemas.identity import UserCreate


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True)
    args = parser.parse_args()
    password = getpass("Administrator password (at least 15 characters): ")
    if password != getpass("Confirm password: "):
        parser.error("Passwords do not match")
    try:
        payload = UserCreate(
            email=args.email, display_name=args.name, password=password, role="admin"
        )
    except ValidationError:
        parser.error("Invalid email, name or password")
    engine = build_engine(Settings().database_url())
    try:
        with Session(engine) as db:
            if db.scalar(select(User.id).where(User.role == "admin")) is not None:
                parser.error("An admin already exists; manage additional users through the API")
            user = User(
                email=payload.email,
                display_name=payload.display_name,
                role="admin",
                password_hash=hash_password(payload.password),
            )
            db.add(user)
            db.flush()
            db.add(
                AuditEvent(
                    actor_kind="operator",
                    actor_id=user.id,
                    action="user.bootstrap",
                    resource_type="user",
                    resource_id=user.id,
                    outcome="success",
                    request_id=str(uuid4()),
                )
            )
            db.commit()
            print("Administrator created")
    except IntegrityError:
        parser.error("Account already exists")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
