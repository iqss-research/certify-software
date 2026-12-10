"""The archive's ledger (paper 3.3.3 and Appendix B, "Ledger, proofs, and snapshots").

An append-only list whose entries (i, kind, H(enc(doc)), t_i) are the leaves of one RFC 9162
tree under the ledger's domain string; every document (a statement with its signature) is
stored content-addressed by that hash. Appends are taken under a lock, so the position a
signed document names is the position its line takes. Heads are signed statements of the
tree's size and root; inclusion and consistency proofs are the standard's. A snapshot holds
every leaf with its document, every head with its proof, and the key log.
"""

from __future__ import annotations

import base64
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rulebook import constants
from rulebook.bundle import Inclusion, SignedHead
from rulebook.enc import enc
from rulebook.merkle import consistency_proof, inclusion_path, ledger_leaf, ledger_root, top_hash
from rulebook.objects import LedgerEntry, LedgerHead, SignedStatement, archive_identity, protocol_context

from .keys import SigningKeys
from .storage import ContentStore, write_durably

ENTRIES_FILE = "entries.jsonl"


class LedgerError(Exception):
    """A position, size or head the ledger does not have."""


@dataclass(frozen=True)
class Appended:
    entry: LedgerEntry
    document_hash: str


class Ledger:
    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.documents = ContentStore(folder / "documents")
        self._heads_folder = folder / "heads"
        self._heads_folder.mkdir(exist_ok=True)
        self._entries: list[LedgerEntry] = self._load_entries()
        self._leaves: list[bytes] = [ledger_leaf(e.to_array()) for e in self._entries]

    # ---- entries ----------------------------------------------------------------------------------

    def _load_entries(self) -> list[LedgerEntry]:
        path = self.folder / ENTRIES_FILE
        if not path.is_file():
            return []
        return [LedgerEntry.from_array(json.loads(line), f"ledger line {i}")
                for i, line in enumerate(path.read_text().splitlines()) if line.strip()]

    @property
    def size(self) -> int:
        return len(self._entries)

    def next_position(self) -> int:
        return len(self._entries)

    def entries(self) -> list[LedgerEntry]:
        return list(self._entries)

    def entry(self, position: int) -> LedgerEntry:
        if not 0 <= position < len(self._entries):
            raise LedgerError(f"the ledger has no line {position}")
        return self._entries[position]

    def append(self, kind: str, document: SignedStatement, time: int) -> Appended:
        """Store the document by its hash and append its line at the next position. Call under
        `lock` when the document names its own position."""
        with self.lock:
            document_hash = self.documents.put(enc(document.to_mapping()))
            entry = LedgerEntry(len(self._entries), kind, document_hash, time)
            with open(self.folder / ENTRIES_FILE, "ab") as handle:
                handle.write(enc(entry.to_array()) + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            self._entries.append(entry)
            self._leaves.append(ledger_leaf(entry.to_array()))
            return Appended(entry, document_hash)

    def has_document(self, document_hash: str) -> bool:
        return any(e.document_hash == document_hash for e in self._entries)

    def position_of_document(self, document_hash: str) -> int | None:
        for e in self._entries:
            if e.document_hash == document_hash:
                return e.index
        return None

    def document(self, document_hash: str) -> dict[str, Any]:
        return json.loads(self.documents.read(document_hash))

    # ---- the tree -----------------------------------------------------------------------------------

    def top_hash(self, size: int | None = None) -> bytes:
        size = self.size if size is None else size
        self._check_size(size)
        return top_hash(self._leaves[:size])

    def root(self, size: int | None = None) -> str:
        size = self.size if size is None else size
        return ledger_root(size, self.top_hash(size) if size else None)

    def inclusion(self, position: int, head_size: int) -> Inclusion:
        self._check_size(head_size)
        if not 0 <= position < head_size:
            raise LedgerError(f"line {position} is not under a head of size {head_size}")
        path = inclusion_path(self._leaves[:head_size], position)
        return Inclusion(self._entries[position].to_array(), [p.hex() for p in path], head_size)

    def consistency(self, old_size: int, new_size: int) -> list[str]:
        self._check_size(new_size)
        if not 0 <= old_size <= new_size:
            raise LedgerError(f"a tree of size {old_size} cannot precede one of size {new_size}")
        return [p.hex() for p in consistency_proof(self._leaves[:new_size], old_size)]

    def _check_size(self, size: int) -> None:
        if not 0 <= size <= self.size:
            raise LedgerError(f"the ledger has {self.size} lines, not {size}")

    # ---- heads --------------------------------------------------------------------------------------

    def sign_head(self, keys: SigningKeys, archive: str, time: int, size: int | None = None) -> SignedHead:
        """Sign a head over the tree at `size` (the whole ledger by default) and store it (head.json)."""
        with self.lock:
            size = self.size if size is None else size
            self._check_size(size)
            top = self.top_hash(size) if size else None
            head = LedgerHead.build(
                size=size, root=ledger_root(size, top), tree_hash=top.hex() if top is not None else None, time=time,
                archive_identity=archive_identity(archive, keys.key_id),
                protocol_context=protocol_context(constants.PROTOCOL_VERSION, constants.SCHEMA_HASH_PLACEHOLDER, keys.key_id),
            )
            signed = keys.sign(dict(head.mapping))
            write_durably(self._heads_folder / f"{size}.json", json.dumps(signed.to_mapping(), indent=1).encode("utf-8"))
            return SignedHead(signed.to_mapping(), self.head_proof(size))

    def heads(self) -> list[SignedHead]:
        heads = []
        for path in sorted(self._heads_folder.glob("*.json"), key=lambda p: int(p.stem)):
            heads.append(SignedHead(json.loads(path.read_text()), self.head_proof(int(path.stem))))
        return heads

    def head(self, size: int) -> SignedHead | None:
        path = self._heads_folder / f"{size}.json"
        return SignedHead(json.loads(path.read_text()), self.head_proof(size)) if path.is_file() else None

    def head_covering(self, position: int) -> SignedHead | None:
        """The first signed head at or after a line: the smallest head whose size exceeds the position."""
        for head in self.heads():
            if head.signed["statement"]["size"] > position:
                return head
        return None

    def latest_head(self) -> SignedHead | None:
        heads = self.heads()
        return heads[-1] if heads else None

    def store_head_proof(self, size: int, proof: bytes) -> None:
        write_durably(self._heads_folder / f"{size}.ots", proof)

    def head_proof(self, size: int) -> bytes | None:
        path = self._heads_folder / f"{size}.ots"
        return path.read_bytes() if path.is_file() else None

    # ---- the snapshot --------------------------------------------------------------------------------

    def snapshot_contents(self) -> dict[str, Any]:
        """The ledger's part of a snapshot (ledger-snapshot.json): every line, every document by
        its hash, the root, and every head with its proof. The service adds the key log and signs."""
        return {
            "entries": [e.to_array() for e in self._entries],
            "documents": {e.document_hash: self.document(e.document_hash) for e in self._entries},
            "root": self.root(),
            "heads": [{**h.signed, "proof": base64.b64encode(h.proof).decode("ascii") if h.proof else None} for h in self.heads()],
        }
