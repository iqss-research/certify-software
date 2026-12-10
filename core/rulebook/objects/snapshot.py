"""The ledger snapshot: a signed copy of the whole ledger, deposited under its own address at least
daily (paper Appendix B; schema-v1/fields/ledger-snapshot.json).

Every line with its document, every signed head with its timestamp proof, the key log, the size
and the root, under the archive's identity and the protocol context. Anyone holding it can recount
the ledger and use its newest head as the reference for finding 10.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..hashing import is_hex64
from .entry import LedgerEntry
from .head import LedgerHead
from .keylog import KeyLogEntry
from .pieces import SignedStatement, validate_archive_identity, validate_protocol_context
from .validation import ValidationError, as_object, field_of, hex64, integer, listing, mapping, no_extra, no_floats, text

SNAPSHOT_FIELDS = ("statement_type", "archive_identity", "protocol_context", "time", "entries", "documents", "size", "root", "heads",
                   "keylog")
SNAPSHOT_HEAD_FIELDS = ("statement", "signature", "signatures", "proof")   # a signed head (either spelling) with its proof as base64 text, or null


@dataclass(frozen=True)
class LedgerSnapshot:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "LedgerSnapshot":
        where = "the ledger snapshot"
        m = as_object(m, where)
        no_extra(m, SNAPSHOT_FIELDS, where)
        text(m, "statement_type", where, choices=("ledger_snapshot",))
        validate_archive_identity(field_of(m, "archive_identity", where), f"{where}'s archive identity")
        validate_protocol_context(field_of(m, "protocol_context", where), f"{where}'s protocol context")
        integer(m, "time", where)
        entries = listing(m, "entries", where)
        for i, entry in enumerate(entries):
            LedgerEntry.from_array(entry, f"{where}'s entry {i}")
        _validate_documents(mapping(m, "documents", where), where)
        if integer(m, "size", where) != len(entries):
            raise ValidationError(f"{where}: the size is not the number of entries")
        hex64(m, "root", where)
        _validate_heads(listing(m, "heads", where), where)
        for i, entry in enumerate(listing(m, "keylog", where)):
            KeyLogEntry.from_mapping(SignedStatement.from_mapping(entry, f"{where}'s key-log entry {i}").statement)
        no_floats(m, where)
        return cls(dict(m))

    @classmethod
    def build(cls, *, archive_identity: Mapping[str, Any], protocol_context: Mapping[str, Any], time: int, entries: Sequence[Sequence[Any]],
              documents: Mapping[str, Mapping[str, Any]], root: str, heads: Sequence[Mapping[str, Any]],
              keylog: Sequence[Mapping[str, Any]]) -> "LedgerSnapshot":
        """A snapshot from its parts, spelled as ledger-snapshot.json says and validated on the way."""
        return cls.from_mapping({
            "statement_type": "ledger_snapshot", "archive_identity": dict(archive_identity), "protocol_context": dict(protocol_context),
            "time": time, "entries": [list(e) for e in entries], "documents": {h: dict(d) for h, d in documents.items()},
            "size": len(entries), "root": root, "heads": [dict(h) for h in heads], "keylog": [dict(k) for k in keylog],
        })

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]


def signed_part(head: Mapping[str, Any]) -> dict[str, Any]:
    """The signed document inside a head record that carries more (a proof, a consistency proof):
    its statement and its signatures, under whichever spelling the record uses."""
    return {key: head[key] for key in ("statement", "signature", "signatures") if key in head}


def _validate_documents(documents: Mapping[str, Any], where: str) -> None:
    """H(enc(doc)) -> the document, each a statement with its signature (ledger-entry.json)."""
    for digest, document in documents.items():
        if not is_hex64(digest):
            raise ValidationError(f"{where}: a document is filed under {digest!r}, not a 64-character hash")
        SignedStatement.from_mapping(document, f"{where}'s document {digest[:8]}")


def _validate_heads(heads: list[Any], where: str) -> None:
    for i, head in enumerate(heads):
        inner = f"{where}'s head {i}"
        head = as_object(head, inner)
        no_extra(head, SNAPSHOT_HEAD_FIELDS, inner)
        signed = SignedStatement.from_mapping(signed_part(head), inner)
        LedgerHead.from_mapping(signed.statement)
        text(head, "proof", inner, nullable=True)
