"""Small records several signed objects share: the public random value, the tool build, the
protocol context, the archive's identity, and a statement together with its signature
(schema-v1/fields/*.json)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..enc import enc
from ..hashing import is_hex64, sha256_hex
from ..signatures import SIGNATURE_NAMES, Signatures, SigningPair
from .validation import ValidationError, as_object, field_of, hex64, integer, mapping, mldsa_signature_hex, no_extra, signature_hex, text


@dataclass(frozen=True)
class Pulse:
    """The public random value beta: source, height, block hash (paper 3.1; receipt.json freshness_pulse)."""
    source: str
    height: int
    block_hash: str

    @classmethod
    def from_mapping(cls, m: object, where: str = "the pulse") -> "Pulse":
        m = as_object(m, where)
        no_extra(m, ("source", "height", "block_hash"), where)
        return cls(text(m, "source", where), integer(m, "height", where), hex64(m, "block_hash", where))

    def to_mapping(self) -> dict[str, Any]:
        return {"source": self.source, "height": self.height, "block_hash": self.block_hash}


@dataclass(frozen=True)
class ToolBuild:
    """(v_tool, h_tool): the certificate software's version and source hash (paper 3.1).

    Spelled as the pair [version, hash] in the receipt (receipt.json tool_build) and as the
    two keys v_tool and h_tool in the capsule (capsule.json).
    """
    version: str
    hash: str

    @classmethod
    def from_pair(cls, pair: object, where: str = "the tool build") -> "ToolBuild":
        if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str) or not is_hex64(pair[1]):
            raise ValidationError(f"{where} is not the pair [version, 64-character hash]")
        return cls(pair[0], pair[1])

    def to_pair(self) -> list[Any]:
        return [self.version, self.hash]


PROTOCOL_CONTEXT_FIELDS = ("version", "schema", "key_id")


def protocol_context(version: str, schema: str | None, key_id: str) -> dict[str, Any]:
    """The protocol context every signed object carries: (v, h_schema, key id) (paper A)."""
    return {"version": version, "schema": schema, "key_id": key_id}


def validate_protocol_context(m: object, where: str) -> Mapping[str, Any]:
    m = as_object(m, where)
    no_extra(m, PROTOCOL_CONTEXT_FIELDS, where)
    text(m, "version", where)
    hex64(m, "schema", where, nullable=True)
    hex64(m, "key_id", where)
    return m


ARCHIVE_IDENTITY_FIELDS = ("name", "key_id")


def archive_identity(name: str, key_id: str) -> dict[str, Any]:
    """The archive's identity as the witness, the heads and the snapshot carry it: its name and
    its signing key's id, key_id = H(k_pub) (the collapsed form, 22 September 2026; head.json)."""
    return {"name": name, "key_id": key_id}


def validate_archive_identity(m: object, where: str) -> Mapping[str, Any]:
    m = as_object(m, where)
    no_extra(m, ARCHIVE_IDENTITY_FIELDS, where)
    text(m, "name", where)
    hex64(m, "key_id", where)
    return m


@dataclass(frozen=True)
class SignedStatement:
    """A statement with the signer's two signatures over enc(statement).

    Its ledger document is {"statement": ..., "signatures": {"ed25519": ..., "mldsa87": ...}}
    (version 1's double signatures; DRAFT spelling). A document spelled {"statement": ...,
    "signature": ...}, with Ed25519 alone, is from before version 1 (the beta archive) and is
    refused: version 1 has no single-signature document (signatures.py). The ledger entry carries
    H(enc(document)), so the anchored head dates the signatures and not only the statement.
    """
    statement: Mapping[str, Any]
    signature: str                  # the Ed25519 signature
    mldsa87: str                    # the ML-DSA-87 signature

    def __post_init__(self) -> None:
        signature_hex(self.signature, "a signature")
        mldsa_signature_hex(self.mldsa87, "an ML-DSA-87 signature")

    @classmethod
    def from_mapping(cls, m: object, where: str = "the signed document") -> "SignedStatement":
        m = as_object(m, where)
        if "signature" in m and "signatures" not in m:
            raise ValidationError(f"{where} carries one signature, the spelling from before version 1's double signatures; "
                                  "version 1 requires both, as {statement, signatures: {ed25519, mldsa87}}")
        no_extra(m, ("statement", "signatures"), where)
        inner = f"{where}'s signatures"
        signatures = as_object(field_of(m, "signatures", where), inner)
        no_extra(signatures, SIGNATURE_NAMES, inner)
        return cls(mapping(m, "statement", where), text(signatures, "ed25519", inner), text(signatures, "mldsa87", inner))

    @classmethod
    def signed(cls, statement: Mapping[str, Any], signer: SigningPair) -> "SignedStatement":
        """The statement with both signatures of the pair."""
        signatures = signer.sign(statement)
        return cls(dict(statement), signatures.ed25519, signatures.mldsa87)

    @property
    def signatures(self) -> Signatures:
        return Signatures(self.signature, self.mldsa87)

    def to_mapping(self) -> dict[str, Any]:
        return {"statement": dict(self.statement), "signatures": self.signatures.to_mapping()}

    def statement_hash(self) -> str:
        return sha256_hex(enc(self.statement))

    def document_hash(self) -> str:
        return sha256_hex(enc(self.to_mapping()))
