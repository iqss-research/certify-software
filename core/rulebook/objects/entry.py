"""E_i = (i, kind, H(enc(doc)), t_i), a ledger entry encoded as a four-element array (paper eq. 6)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .. import constants
from ..hashing import is_hex64
from .validation import ValidationError, is_int


@dataclass(frozen=True)
class LedgerEntry:
    index: int
    kind: str
    document_hash: str
    time: int

    @classmethod
    def from_array(cls, a: object, where: str = "the ledger entry") -> "LedgerEntry":
        if not isinstance(a, (list, tuple)) or len(a) != 4:
            raise ValidationError(f"{where} is not a four-element array")
        index, kind, document_hash, time = a
        if not is_int(index) or index < 0:
            raise ValidationError(f"{where}: the position is not a non-negative integer")
        if kind not in constants.LEDGER_KINDS:
            raise ValidationError(f"{where}: the kind {kind!r} is not one of {list(constants.LEDGER_KINDS)}")
        if not is_hex64(document_hash):
            raise ValidationError(f"{where}: the document hash is not 64 lowercase hexadecimal characters")
        if not is_int(time) or time < 0:
            raise ValidationError(f"{where}: the time is not a non-negative integer")
        return cls(index, kind, document_hash, time)

    def to_array(self) -> list[Any]:
        return [self.index, self.kind, self.document_hash, self.time]
