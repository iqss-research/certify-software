"""The key log (paper Appendix B, "Operator change and the key log"; schema-v1/fields/keylog-entry.json).

A list of entries of kind K, each signed by the archive's offline root key: a signing key with
its key id and public key, its validity interval, its successor, and the recognized
certificate-software builds with their recognition intervals. An entry is never edited: a
rotation appends a first entry for the new key, and a closing entry for the old key once every
statement signed under it has its public date (the paper: a retiring key's interval closes no
earlier than the latest confirmed public date of any statement signed under it, so that a
calendar's delay never fails an honest certificate; service.py close_retired_keys); recognizing a
build appends a fresh entry for the current key. The reader of the log takes the latest entry for
each key id. Every entry is also a line of the ledger. The archive's seed key rotates
with the signing key, so the key id names both.
"""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from rulebook import constants
from rulebook.objects import recognized_custodian, KeyLogEntry, SignedStatement, ToolBuild, protocol_context, recognized_build
from rulebook.signatures import SigningPair, public_key_hex

__all__ = ["KeyLog", "KeyLogError", "key_entry", "recognized_build"]


class KeyLogError(Exception):
    """A key log with no live key, or an entry that does not fit."""


def key_entry(root: SigningPair, public_key: Ed25519PublicKey, valid_from: int, builds: Sequence[dict[str, Any]], *,
              seed_public_key: str, mldsa_public_key: str, seed_chain_anchor: str,
              valid_to: int | None = None, successor_key_id: str | None = None,
              custodians: Sequence[dict[str, Any]] = ()) -> SignedStatement:
    """One key-log entry, signed doubly by the root key, whose id the entry's protocol context names;
    with the public seed key in force with the signing key (paper S8), the signing key's ML-DSA-87
    public half (the double signatures, DRAFT) and the anchor of the one-way chain beside the seed
    key (DRAFT), all three on every entry."""
    entry = KeyLogEntry.build(
        public_key=public_key_hex(public_key), valid_from=valid_from, valid_to=valid_to, successor_key_id=successor_key_id,
        recognized_builds=builds, recognized_custodians=custodians, seed_public_key=seed_public_key, mldsa_public_key=mldsa_public_key,
        seed_chain_anchor=seed_chain_anchor,
        protocol_context=protocol_context(constants.PROTOCOL_VERSION, constants.SCHEMA_HASH_PLACEHOLDER, root.key_id),
    )
    return SignedStatement.signed(dict(entry.mapping), root)


class KeyLog:
    """The archive's key log as a file of signed entries, one JSON document per line."""

    def __init__(self, path: Path):
        self.path = path
        self._entries: list[SignedStatement] = []
        if path.is_file():
            for line in path.read_text().splitlines():
                if line.strip():
                    self._entries.append(SignedStatement.from_mapping(json.loads(line), "a key-log line"))

    def entries(self) -> list[SignedStatement]:
        return list(self._entries)

    def append(self, entry: SignedStatement) -> None:
        KeyLogEntry.from_mapping(entry.statement)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry.to_mapping()) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        self._entries.append(entry)

    def latest_for(self, key_id_: str) -> KeyLogEntry | None:
        signed = self.latest_signed_for(key_id_)
        return KeyLogEntry.from_mapping(signed["statement"]) if signed else None

    def latest_signed_for(self, key_id_: str) -> dict[str, Any] | None:
        """The latest entry for a key as the signed document a bundle carries."""
        for entry in reversed(self._entries):
            if entry.statement["key_id"] == key_id_:
                return entry.to_mapping()
        return None

    def latest_entries(self) -> dict[str, KeyLogEntry]:
        """The latest entry per key id, in the order the keys first appeared."""
        latest: dict[str, KeyLogEntry] = {}
        for entry in self._entries:
            latest[entry.statement["key_id"]] = KeyLogEntry.from_mapping(entry.statement)
        return latest

    def current(self) -> KeyLogEntry:
        """The signing key in force: of the keys whose interval is still open, the one that entered
        the log last. A key rotated away stays open until its closing entry is written (retiring),
        so more than one open key is the ordinary state for a while after a rotation."""
        live = [e for e in self.latest_entries().values() if e.is_live]
        if not live:
            raise KeyLogError("the key log names no live signing key")
        return live[-1]

    def retiring(self) -> list[KeyLogEntry]:
        """The keys rotated away whose closing entry is not written yet, oldest first."""
        live = [e for e in self.latest_entries().values() if e.is_live]
        return live[:-1]

    def successor_of(self, key_id_: str) -> KeyLogEntry | None:
        """The key that entered the log right after this one: the closing entry names it."""
        keys = list(self.latest_entries())
        if key_id_ not in keys or keys.index(key_id_) + 1 == len(keys):
            return None
        return self.latest_entries()[keys[keys.index(key_id_) + 1]]

    def build_recognized(self, tool: ToolBuild, at: int) -> bool:
        return self.current().build_recognized_at(tool, at)

    def entry_valid_at(self, key_id_: str, at: int) -> bool:
        entry = self.latest_for(key_id_)
        return entry is not None and entry.valid_at(at)
