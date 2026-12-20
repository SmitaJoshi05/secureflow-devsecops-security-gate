from datetime import UTC, datetime
from hashlib import sha256
from secrets import token_urlsafe

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, type=Type.ID)
# Unknown accounts still perform equivalent password verification.
DUMMY_HASH = hasher.hash(token_urlsafe(32))


def now() -> datetime:
    return datetime.now(UTC)


def token() -> str:
    return token_urlsafe(32)


def digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    return hasher.hash(password)


def verify_password(stored: str, password: str) -> bool:
    try:
        return hasher.verify(stored, password)
    except (VerificationError, InvalidHashError):
        return False
