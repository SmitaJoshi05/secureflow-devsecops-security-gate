"""Synthetic scanner fixture only. Do not execute or deploy."""
import hashlib


def legacy_hash(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
