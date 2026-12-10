"""A signed ledger head: the tree's size, its root (wrapped) and top hash, the time, the archive's
identity and the protocol context (paper 3.3.3; schema-v1/fields/head.json)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .pieces import validate_archive_identity, validate_protocol_context
from .validation import ValidationError, as_object, field_of, hex64, integer, listing, no_extra, no_floats, signature_hex, text

HEAD_FIELDS = ("statement_type", "size", "root", "tree_hash", "time", "archive_identity", "protocol_context", "cosignatures")


@dataclass(frozen=True)
class LedgerHead:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "LedgerHead":
        where = "the ledger head"
        m = as_object(m, where)
        no_extra(m, HEAD_FIELDS, where)
        text(m, "statement_type", where, choices=("head",))
        size = integer(m, "size", where)
        hex64(m, "root", where)
        tree_hash = hex64(m, "tree_hash", where, nullable=True)
        if (tree_hash is None) != (size == 0):
            raise ValidationError(f"{where}: tree_hash is null exactly when the size is 0")
        integer(m, "time", where)
        validate_archive_identity(field_of(m, "archive_identity", where), f"{where}'s archive identity")
        validate_protocol_context(field_of(m, "protocol_context", where), f"{where}'s protocol context")
        _validate_cosignatures(listing(m, "cosignatures", where), where)
        no_floats(m, where)
        return cls(dict(m))

    @classmethod
    def build(cls, *, size: int, root: str, tree_hash: str | None, time: int, archive_identity: Mapping[str, Any],
              protocol_context: Mapping[str, Any], cosignatures: Sequence[Mapping[str, Any]] = ()) -> "LedgerHead":
        """A head from its parts, spelled as head.json says and validated on the way."""
        return cls.from_mapping({
            "statement_type": "head", "size": size, "root": root, "tree_hash": tree_hash, "time": time,
            "archive_identity": dict(archive_identity), "protocol_context": dict(protocol_context),
            "cosignatures": [dict(c) for c in cosignatures],
        })

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]

    @property
    def protocol_version(self) -> str:
        return self.mapping["protocol_context"]["version"]

    @property
    def key_id(self) -> str:
        return self.mapping["protocol_context"]["key_id"]


def _validate_cosignatures(cosignatures: list[Any], where: str) -> None:
    """Optional signatures by independent parties; each names its key id (paper 3.3.3)."""
    for i, co in enumerate(cosignatures):
        inner = f"{where}'s cosignature {i}"
        co = as_object(co, inner)
        no_extra(co, ("key_id", "signature"), inner)
        hex64(co, "key_id", inner)
        signature_hex(text(co, "signature", inner), f"{where}: cosignature {i}")
