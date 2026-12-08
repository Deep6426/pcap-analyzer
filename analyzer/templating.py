"""Group concrete URLs into endpoint templates, e.g. /users/42/orders/7 -> /users/{id}/orders/{id}.

This is what API-discovery tools do: different values of a path parameter are
the same endpoint. Each path segment is checked against a few patterns; a
segment that looks like a value (number, UUID, hash, long token, email, date)
is replaced by a named placeholder. Plain words are kept as they are.
"""
from __future__ import annotations

import re
from functools import lru_cache

RULES = [
    ("{id}", re.compile(r"^-?\d+$")),
    ("{uuid}", re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")),
    ("{hash}", re.compile(r"^[0-9a-fA-F]{16,}$")),
    ("{date}", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
    ("{email}", re.compile(r"^[^@/\s]+@[^@/\s]+\.[A-Za-z]{2,}$")),
    ("{version}", re.compile(r"^\d+(\.\d+)+$")),
]
# long mixed letters+digits (tokens, ObjectIds, slugs with ids) - must contain a digit
TOKEN = re.compile(r"^(?=.*\d)[A-Za-z0-9_\-]{20,}$")


@lru_cache(maxsize=4096)
def segment_template(seg: str) -> str:
    if not seg:
        return seg
    for name, rx in RULES:
        if rx.match(seg):
            return name
    if TOKEN.match(seg):
        return "{token}"
    return seg


@lru_cache(maxsize=4096)
def path_template(path: str) -> str:
    """'/users/42/orders/7' -> '/users/{id}/orders/{id}'. Version prefixes like /v1/ are kept."""
    if not path.startswith("/"):
        return path
    return "/".join(segment_template(s) for s in path.split("/"))
