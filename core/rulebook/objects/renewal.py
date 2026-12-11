"""The renewal statement: the archive's signed word that at a time it hashed every object it
stores under a successor hash function, built one tree over the digests and put the tree's root
to the public record (paper S8, "Renewal"; RFC 4998's idea; schema-v1/renewal.md and
fields/renewal.json; the spellings ours, DRAFT, 11 December 2026).

A statement names the function (constants.SUCCESSOR_HASHES), the public record its timestamp
goes into, the time, the leaf count, the root (the tree wrapped under certified-renewal-v1|,
hashed under the same function, so its length is the function's) and the previous renewal's
ledger document hash, or null for the first. Its ledger line has kind R. A bundle carries, for
each renewal it is under, the objects of that bundle with their paths to the root, each named by
the role the reader finds it by (the constants below) and by its SHA-256, which is the name the
archive stores it under.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .. import constants
from ..hashing import digest_size
from .pieces import validate_archive_identity, validate_protocol_context
from .validation import ValidationError, as_object, field_of, hex64, hex_bytes, integer, no_extra, no_floats, text

RENEWAL_FIELDS = ("statement_type", "archive_identity", "protocol_context", "hash", "record", "time", "size", "root", "previous")

# The kinds of object a renewal's leaves name (renewal.md): a ledger document, a signed head, a
# confirmed timestamp proof, a packed replication dataset, a blob of the evidence set, a
# custodian statement, a container image.
OBJECT_KINDS = ("document", "head", "proof", "package", "blob", "custody", "image")

# The roles a bundle's renewal entry names its objects by; the reader resolves each to bytes in
# hand by the role (verify/renewal.py), the archive names them from the bundle's parts.
ROLE_CERTIFICATE = "certificate"
ROLE_RECEIPT = "receipt"
ROLE_WITNESS = "witness"
ROLE_SUPERSEDED_RECEIPT = "superseded receipt"
ROLE_SUPERSEDED_RECEIPT_PROOF = "superseded receipt proof"
ROLE_CUSTODY = "custody"
ROLE_KEYLOG_ENTRY = "keylog entry"
ROLE_HEAD = "head {size}"
ROLE_HEAD_PROOF = "head {size} proof"
ROLE_RECEIPT_PROOF = "receipt proof"
ROLE_CERTIFICATE_PROOF = "certificate proof"
ROLE_RENEWAL_PROOF = "renewal {position} proof"
ROLE_PACKAGE = "package"
ROLE_MANIFESTS = "manifests"
ROLE_TRANSCRIPT = "transcript {index}"
ROLE_BLOB = "blob"
ROLE_CLOSURE_REPORT = "closure report"
ROLE_SEED_SENSITIVITY = "seed sensitivity"
ROLE_PUBLIC_ESTIMATES = "public estimates"
ROLE_CONTAINER_IMAGE = "container image"


@dataclass(frozen=True)
class RenewalStatement:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "RenewalStatement":
        where = "the renewal statement"
        m = as_object(m, where)
        no_extra(m, RENEWAL_FIELDS, where)
        text(m, "statement_type", where, choices=("renewal",))
        validate_archive_identity(field_of(m, "archive_identity", where), f"{where}'s archive identity")
        validate_protocol_context(field_of(m, "protocol_context", where), f"{where}'s protocol context")
        name = text(m, "hash", where, choices=constants.SUCCESSOR_HASHES)
        text(m, "record", where, choices=constants.RENEWAL_RECORDS)
        integer(m, "time", where)
        integer(m, "size", where, minimum=1)
        hex_bytes(m, "root", where, lengths=[digest_size(name)])
        hex64(m, "previous", where, nullable=True)
        no_floats(m, where)
        return cls(dict(m))

    @classmethod
    def build(cls, *, archive_identity: Mapping[str, Any], protocol_context: Mapping[str, Any], hash: str, record: str, time: int,
              size: int, root: str, previous: str | None) -> "RenewalStatement":
        """A statement from its parts, spelled as renewal.json says and validated on the way."""
        return cls.from_mapping({
            "statement_type": "renewal", "archive_identity": dict(archive_identity), "protocol_context": dict(protocol_context),
            "hash": hash, "record": record, "time": time, "size": size, "root": root, "previous": previous,
        })

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]

    @property
    def hash_name(self) -> str:
        return self.mapping["hash"]

    @property
    def record(self) -> str:
        return self.mapping["record"]

    @property
    def time(self) -> int:
        return self.mapping["time"]

    @property
    def size(self) -> int:
        return self.mapping["size"]

    @property
    def root(self) -> str:
        return self.mapping["root"]

    @property
    def previous(self) -> str | None:
        return self.mapping["previous"]

    @property
    def protocol_version(self) -> str:
        return self.mapping["protocol_context"]["version"]

    @property
    def key_id(self) -> str:
        return self.mapping["protocol_context"]["key_id"]


def validate_object_entry(raw: object, where: str, hash_name: str, size: int) -> dict[str, Any]:
    """One object of a bundle's renewal entry (renewals/<position>.json): its role, kind, SHA-256
    name, digest under the function, leaf index below the size, and path of sibling digests."""
    m = as_object(raw, where)
    no_extra(m, ("role", "kind", "name", "digest", "index", "path"), where)
    length = digest_size(hash_name)
    role = text(m, "role", where)
    kind = text(m, "kind", where, choices=OBJECT_KINDS)
    name = hex64(m, "name", where)
    digest = hex_bytes(m, "digest", where, lengths=[length])
    index = integer(m, "index", where)
    if index >= size:
        raise ValidationError(f"{where}: the index {index} is not below the renewal's size {size}")
    path = field_of(m, "path", where)
    if not isinstance(path, list) or not all(isinstance(p, str) and len(p) == 2 * length and all(c in "0123456789abcdef" for c in p) for p in path):
        raise ValidationError(f"{where}: the path is not a list of {length}-byte digests as lowercase hexadecimal")
    return {"role": role, "kind": kind, "name": name, "digest": digest, "index": index, "path": list(path)}
