"""The operator's secret (paper S8, "Interface"): the archive's two writes need an uploader's
login; the operator's actions over HTTP, making an account and recording a publication, need the
operator's. One secret, kept as its hash in the state folder, set with `archive-service
operator-secret`."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from rulebook.hashing import sha256_hex

from .storage import write_durably

MIN_SECRET_LENGTH = 16


class OperatorSecret:
    def __init__(self, path: Path) -> None:
        self.path = path

    @property
    def is_set(self) -> bool:
        return self.path.is_file()

    def set(self) -> str:
        """A fresh secret; its hash replaces any earlier one. Shown once, stored nowhere here."""
        secret = secrets.token_urlsafe(24)
        write_durably(self.path, json.dumps({"hash": sha256_hex(secret.encode("utf-8"))}, indent=1).encode("utf-8"), mode=0o600)
        return secret

    def check(self, secret: str | None) -> bool:
        if not secret or len(secret) < MIN_SECRET_LENGTH or not self.is_set:
            return False
        stored = json.loads(self.path.read_text()).get("hash")
        return sha256_hex(secret.encode("utf-8")) == stored
