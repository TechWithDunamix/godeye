"""Agent keys and management tokens.

A key reads ``gde_<environment>_<key id>_<secret>``: the key id (public, 12 characters) finds the credential record, and the
whole key is checked against an HMAC-SHA256 under the server's pepper. The secret is 32 random bytes, so a fast keyed hash is
enough (no password stretching needed), and a key can't be guessed from ids or times. Raw keys exist only in the creation answer.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

KEY_PATTERN = re.compile(r"^gde_([a-z]+)_([A-Za-z0-9]{12})_([A-Za-z0-9_-]{40,64})$")
ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def new_id(prefix: str, length: int = 20) -> str:
    return f"{prefix}_" + "".join(secrets.choice(ID_ALPHABET) for _ in range(length))


def new_key(environment: str) -> tuple[str, str]:
    """A fresh key and its key id."""
    key_id = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") for _ in range(12))
    return f"gde_{environment}_{key_id}_{secrets.token_urlsafe(32)}", key_id


def hash_key(key: str, pepper: str) -> str:
    return hmac.new(pepper.encode(), key.encode(), hashlib.sha256).hexdigest()


def key_id_of(key: str) -> str | None:
    found = KEY_PATTERN.match(key or "")
    return found.group(2) if found else None


def same(given: str, stored: str) -> bool:
    return hmac.compare_digest(given.encode(), stored.encode())


def bearer(header: str | None) -> str | None:
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    return value.strip() if scheme.lower() == "bearer" and value.strip() else None
