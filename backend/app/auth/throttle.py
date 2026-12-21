from sqlalchemy import case
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.auth.security import digest, now
from app.models import LoginThrottle


def consume(db: Session, key: str, seconds: int, limit: int) -> bool:
    """Atomic, database-backed fixed-window counter; works across application workers."""
    window = int(now().timestamp()) // seconds
    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    statement = insert(LoginThrottle).values(key=digest(key), window=window, count=1)
    stmt = statement.on_conflict_do_update(
        index_elements=[LoginThrottle.key],
        set_={
            "window": window,
            "count": case((LoginThrottle.window == window, LoginThrottle.count + 1), else_=1),
        },
    ).returning(LoginThrottle.count)
    count = db.scalar(stmt)
    return count is not None and count <= limit
