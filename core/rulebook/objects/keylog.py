"""K: one signing key, its validity interval, its successor, the recognized certificate-software
builds and, since 5 October 2026, the recognized custodians (secure facilities, each with its public
key and interval; paper S3.5 and S8), signed by the archive's offline root key (schema-v1/fields/keylog-entry.json).

The entry's protocol context names the root key as its key id. Since 12 October 2026 the entry also
carries the public seed key in force with the signing key (paper S8, "Operator change and the key
log"): the seed key rotates with the signing key, and each receipt's seed proof is checked under
the seed key the entry for its key id lists. Entries written before then carry none.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..hashing import is_hex64, sha256_hex
from .pieces import ToolBuild, validate_protocol_context
from .validation import ValidationError, as_object, field_of, hex64, integer, listing, mldsa_public_key_hex, no_extra, no_floats, text

KEYLOG_FIELDS = ("statement_type", "key_id", "public_key", "valid_from", "valid_to", "successor_key_id", "recognized_builds",
                 "protocol_context", "recognized_custodians", "seed_public_key", "mldsa_public_key", "seed_chain_anchor")
BUILD_FIELDS = ("v_tool", "h_tool", "recognized_from", "recognized_to")
CUSTODIAN_FIELDS = ("name", "public_key", "key_id", "recognized_from", "recognized_to", "mldsa_public_key")


def recognized_build(version: str, hash_: str, since: int, until: int | None = None) -> dict[str, Any]:
    """One entry of recognized_builds (keylog-entry.json)."""
    return {"v_tool": version, "h_tool": hash_, "recognized_from": since, "recognized_to": until}


def recognized_custodian(name: str, public_key: str, since: int, until: int | None = None, *,
                         mldsa_public_key: str) -> dict[str, Any]:
    """One entry of recognized_custodians: a secure facility by name, its Ed25519 public key (32 raw
    bytes as hex), its ML-DSA-87 public key (2,592 raw bytes as hex; DRAFT), with which it signs
    doubly like every version-1 key, and its interval of recognition; the key id is the Ed25519
    key's hash."""
    if not is_hex64(public_key):
        raise ValidationError("a custodian's public key is 64 lowercase hexadecimal characters")
    return {"name": name, "public_key": public_key, "key_id": sha256_hex(bytes.fromhex(public_key)),
            "recognized_from": since, "recognized_to": until, "mldsa_public_key": mldsa_public_key}


@dataclass(frozen=True)
class KeyLogEntry:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "KeyLogEntry":
        where = "the key-log entry"
        m = as_object(m, where)
        no_extra(m, KEYLOG_FIELDS, where)
        text(m, "statement_type", where, choices=("keylog",))
        key_id = hex64(m, "key_id", where)
        public_key = hex64(m, "public_key", where)
        if sha256_hex(bytes.fromhex(public_key)) != key_id:
            raise ValidationError(f"{where}: the key id is not the hash of the public key it carries")
        integer(m, "valid_from", where)
        integer(m, "valid_to", where, nullable=True)
        hex64(m, "successor_key_id", where, nullable=True)
        _validate_recognized_builds(listing(m, "recognized_builds", where), where)
        if "recognized_custodians" in m:                 # optional: empty by default
            _validate_recognized_custodians(listing(m, "recognized_custodians", where), where)
        hex64(m, "seed_public_key", where)               # every version-1 key: its seed key, its ML-DSA-87 half and its chain anchor
        mldsa_public_key_hex(m, "mldsa_public_key", where)
        hex64(m, "seed_chain_anchor", where)
        validate_protocol_context(field_of(m, "protocol_context", where), f"{where}'s protocol context")
        no_floats(m, where)
        return cls(dict(m))

    @classmethod
    def build(cls, *, public_key: str, valid_from: int, valid_to: int | None, successor_key_id: str | None,
              recognized_builds: Sequence[Mapping[str, Any]], protocol_context: Mapping[str, Any],
              seed_public_key: str, mldsa_public_key: str, seed_chain_anchor: str,
              recognized_custodians: Sequence[Mapping[str, Any]] = ()) -> "KeyLogEntry":
        """K for the key whose 32 raw bytes `public_key` spells in hex; its key id is their hash; with the
        public seed key (32 raw bytes in hex) in force with it, the ML-DSA-87 public key (2,592 raw
        bytes in hex) that signs beside it under the same key id, and the anchor chi_0 of the one-way
        chain beside the seed key (32 raw bytes in hex) (both DRAFT, December 2026): every version-1
        key has all three from its first entry."""
        if not is_hex64(public_key):
            raise ValidationError("the public key is not 64 lowercase hexadecimal characters")
        entry = {
            "statement_type": "keylog", "key_id": sha256_hex(bytes.fromhex(public_key)), "public_key": public_key,
            "valid_from": valid_from, "valid_to": valid_to, "successor_key_id": successor_key_id,
            "recognized_builds": [dict(b) for b in recognized_builds], "protocol_context": dict(protocol_context),
            "seed_public_key": seed_public_key, "mldsa_public_key": mldsa_public_key, "seed_chain_anchor": seed_chain_anchor,
        }
        if recognized_custodians:
            entry["recognized_custodians"] = [dict(c) for c in recognized_custodians]
        return cls.from_mapping(entry)

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]

    @property
    def seed_public_key(self) -> str:
        return self.mapping["seed_public_key"]

    @property
    def seed_chain_anchor(self) -> str:
        """chi_0 of the one-way chain beside the seed key; every receipt under the key carries a link."""
        return self.mapping["seed_chain_anchor"]

    @property
    def mldsa_public_key(self) -> str:
        """The ML-DSA-87 public key that signs beside the Ed25519 key under the same key id."""
        return self.mapping["mldsa_public_key"]

    @property
    def is_live(self) -> bool:
        return self.mapping["valid_to"] is None

    def valid_at(self, t: int) -> bool:
        until = self.mapping["valid_to"]
        return self.mapping["valid_from"] <= t and (until is None or t <= until)

    def build_recognized_at(self, tool: ToolBuild, t: int) -> bool:
        return any(b["v_tool"] == tool.version and b["h_tool"] == tool.hash and b["recognized_from"] <= t
                   and (b["recognized_to"] is None or t <= b["recognized_to"])
                   for b in self.mapping["recognized_builds"])

    @property
    def custodians(self) -> list[Mapping[str, Any]]:
        return list(self.mapping.get("recognized_custodians", []))

    def custodian_key(self, key_id: str) -> str | None:
        """The Ed25519 public key (hex) of the recognized custodian with this key id, or None."""
        return next((c["public_key"] for c in self.custodians if c["key_id"] == key_id), None)

    def custodian_keys(self, key_id: str) -> tuple[str, str] | None:
        """The recognized custodian's Ed25519 public key and its ML-DSA-87 key, or None."""
        return next(((c["public_key"], c["mldsa_public_key"]) for c in self.custodians if c["key_id"] == key_id), None)

    def custodian_recognized_at(self, key_id: str, t: int) -> bool:
        return any(c["key_id"] == key_id and c["recognized_from"] <= t and (c["recognized_to"] is None or t <= c["recognized_to"])
                   for c in self.custodians)


def _validate_recognized_builds(builds: list[Any], where: str) -> None:
    for i, b in enumerate(builds):
        inner = f"{where}'s recognized build {i}"
        b = as_object(b, inner)
        no_extra(b, BUILD_FIELDS, inner)
        text(b, "v_tool", inner)
        hex64(b, "h_tool", inner)
        integer(b, "recognized_from", inner)
        integer(b, "recognized_to", inner, nullable=True)


def _validate_recognized_custodians(custodians: list[Any], where: str) -> None:
    for i, c in enumerate(custodians):
        inner = f"{where}'s recognized custodian {i}"
        c = as_object(c, inner)
        no_extra(c, CUSTODIAN_FIELDS, inner)
        text(c, "name", inner)
        public_key = hex64(c, "public_key", inner)
        if hex64(c, "key_id", inner) != sha256_hex(bytes.fromhex(public_key)):
            raise ValidationError(f"{inner}: the key id is not the hash of the public key")
        integer(c, "recognized_from", inner)
        integer(c, "recognized_to", inner, nullable=True)
        mldsa_public_key_hex(c, "mldsa_public_key", inner)      # a custodian signs doubly, like every version-1 key
