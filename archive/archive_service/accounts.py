"""Uploader accounts (paper Appendix B, "Interface"; Appendix C, "The receipt's fields").

An upload carries a secret of at least sixteen characters that resolves to an uploader
account: a stable pseudonym, which the receipt records, and the identity assurance the
archive learned when the account was made (shared, account, orcid). The service stores only
the hash of each secret. The connector registers accounts; a command creates one for tests.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from rulebook import constants
from rulebook.hashing import sha256_hex

from .storage import write_durably

MIN_SECRET_LENGTH = 16


class AccountError(Exception):
    """A secret too short, an unknown assurance, or a pseudonym already taken."""


@dataclass(frozen=True)
class Account:
    pseudonym: str
    identity_assurance: str


class Accounts:
    """The account table: hash of the secret -> account, kept as one JSON file."""

    def __init__(self, path: Path):
        self.path = path
        self._by_hash: dict[str, dict[str, str]] = json.loads(path.read_text()) if path.is_file() else {}

    def create(self, pseudonym: str, identity_assurance: str, secret: str | None = None) -> str:
        """Add an account and return its secret (a fresh one unless given)."""
        if identity_assurance not in constants.IDENTITY_ASSURANCE:
            raise AccountError(f"identity assurance must be one of {list(constants.IDENTITY_ASSURANCE)}")
        if not pseudonym:
            raise AccountError("a pseudonym is required")
        if any(a["pseudonym"] == pseudonym for a in self._by_hash.values()):
            raise AccountError(f"the pseudonym {pseudonym!r} is already taken")
        if secret is None:
            secret = secrets.token_urlsafe(24)
        if len(secret) < MIN_SECRET_LENGTH:
            raise AccountError(f"an uploader secret has at least {MIN_SECRET_LENGTH} characters")
        self._by_hash[sha256_hex(secret.encode("utf-8"))] = {"pseudonym": pseudonym, "identity_assurance": identity_assurance}
        write_durably(self.path, json.dumps(self._by_hash, indent=1).encode("utf-8"), mode=0o600)
        return secret

    def add_secret(self, pseudonym: str) -> str:
        """A fresh secret for an account that exists (one author, another deposit); the
        assurance stays the account's."""
        existing = next((a for a in self._by_hash.values() if a["pseudonym"] == pseudonym), None)
        if existing is None:
            raise AccountError(f"no account has the pseudonym {pseudonym!r}")
        secret = secrets.token_urlsafe(24)
        self._by_hash[sha256_hex(secret.encode("utf-8"))] = dict(existing)
        write_durably(self.path, json.dumps(self._by_hash, indent=1).encode("utf-8"), mode=0o600)
        return secret

    def has(self, pseudonym: str) -> bool:
        return any(a["pseudonym"] == pseudonym for a in self._by_hash.values())

    def resolve(self, secret: str | None) -> Account | None:
        if not secret:
            return None
        found = self._by_hash.get(sha256_hex(secret.encode("utf-8")))
        return Account(found["pseudonym"], found["identity_assurance"]) if found else None

    def pseudonyms(self) -> list[str]:
        """The distinct pseudonyms; an account with several secrets is listed once."""
        return sorted({a["pseudonym"] for a in self._by_hash.values()})
