"""Which archive account an author deposits under (paper Appendix B, "Interface"; Appendix C,
"The receipt's fields").

The receipt records a stable pseudonym and the identity assurance, never the repository identity.
This module keeps the mapping from a repository identity ("<host>/<account identifier>") to the
pseudonym in the connector's private store, makes the archive account the first time an author
registers, and mints a fresh uploader secret for every later registration of the same author.
"""
from __future__ import annotations

import secrets

from archive_service.accounts import Accounts

from .store import Store

PSEUDONYM_PREFIX = "uploader-"
PSEUDONYM_HEX_CHARS = 12


class Uploaders:
    def __init__(self, store: Store, accounts: Accounts) -> None:
        self.store = store
        self.accounts = accounts

    def secret_for(self, identity: str, identity_assurance: str) -> tuple[str, str]:
        """The author's pseudonym and a fresh uploader secret; the account is made on first sight.
        The assurance recorded is the one learned when the account was made."""
        pseudonym = self.store.pseudonym_for(identity)
        if pseudonym is not None and self.accounts.has(pseudonym):
            return pseudonym, self.accounts.add_secret(pseudonym)
        pseudonym = self._fresh_pseudonym()
        secret = self.accounts.create(pseudonym, identity_assurance)
        self.store.remember_pseudonym(identity, pseudonym)
        return pseudonym, secret

    def _fresh_pseudonym(self) -> str:
        while True:
            candidate = PSEUDONYM_PREFIX + secrets.token_hex(PSEUDONYM_HEX_CHARS // 2)
            if not self.accounts.has(candidate):
                return candidate
