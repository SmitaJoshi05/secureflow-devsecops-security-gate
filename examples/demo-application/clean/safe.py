"""Remediated synthetic source fixture."""
import hashlib


def integrity_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
