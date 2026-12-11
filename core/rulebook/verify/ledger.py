"""Finding 10: the archive's ledger holds this certificate (paper 4.1, 3.3.3).

The D and W entries each carry an inclusion proof under a signed head whose signature
verifies; the entries name the documents in hand at the positions they name; the heads'
timestamp proofs (confirmed against the stored header chain when the reader supplies one, as
findings 8 and 9 confirm theirs); and, against a reference head (a ledger snapshot's or a live one), a
consistency proof that the reference extends the certificate's heads. Cosignatures a head
carries are listed as not checked and never change the finding's state: version 1 verifies
none, since the reader pins only the trust root and one block hash (paper sm:anchor, 2026-11-07).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..bundle import Bundle, HeadView
from ..enc import enc
from ..hashing import is_hex64, sha256_hex
from ..merkle import ledger_leaf, ledger_root, root_from_inclusion, verify_consistency
from ..objects import LedgerHead, SignedStatement, ValidationError
from ..objects.snapshot import signed_part
from ..objects.validation import as_object, field_of, integer, listing
from ..signatures import Signatures
from ..report import Finding
from .context import LEDGER_DOCUMENTS, entry_names_document, short
from .keys import PINNED_SOURCE, NamedKey, TrustAnchors, half_key_note, key_named, no_key_reason
from .chain import StoredChain
from .proof_parts import check_proof

REFERENCE_TITLE = "A reference head extends the certificate's heads"


def cosignature_note(cosignatures: Sequence[Mapping[str, Any]]) -> str:
    """The report's listing of a head's cosignatures, appended to the detail of the part about that
    head: "; 2 cosignatures not checked (key ids …, …)", or "" for a head carrying none (head.json)."""
    if not cosignatures:
        return ""
    plural = "s" if len(cosignatures) > 1 else ""
    ids = ", ".join(short(c["key_id"]) for c in cosignatures)
    return f"; {len(cosignatures)} cosignature{plural} not checked (key id{plural} {ids})"


@dataclass
class ReferenceHead:
    """A newer signed head with a consistency proof from one of the certificate's heads:
    {"statement": head, "signatures": {...} (or "signature": hex), "consistency_proof": {"from_size": n, "path": [hex, ...]}}."""
    statement: Mapping[str, Any]
    signatures: Signatures
    from_size: int
    path: list[bytes]

    @property
    def signature(self) -> str:
        return self.signatures.ed25519

    @classmethod
    def from_mapping(cls, data: object) -> "ReferenceHead":
        """Raises ValidationError when the data is not a signed head with a consistency proof."""
        where = "the reference head"
        data = as_object(data, where)
        # Other keys are left alone: a head as the archive serves it (/heads/<size>) carries its
        # timestamp proof beside the statement and the signature, and a reader pastes it whole.
        signed = SignedStatement.from_mapping(signed_part(data), where)
        LedgerHead.from_mapping(signed.statement)
        inner = f"{where}'s consistency proof"
        proof = as_object(field_of(data, "consistency_proof", where), inner)
        from_size = integer(proof, "from_size", inner)
        path = listing(proof, "path", inner)
        if not all(is_hex64(p) for p in path):
            raise ValidationError(f"{inner}: the path is not a list of 64-character hashes")
        return cls(statement=signed.statement, signatures=signed.signatures, from_size=from_size, path=[bytes.fromhex(p) for p in path])

    @classmethod
    def from_file(cls, path: str | Path) -> "ReferenceHead":
        """Raises OSError for an unreadable file and ValidationError for anything but a reference head."""
        try:
            data = json.loads(Path(path).read_bytes())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"the reference head is not valid JSON: {exc}") from exc
        return cls.from_mapping(data)


def check_ledger(bundle: Bundle, anchors: TrustAnchors, reference: ReferenceHead | None, chain: StoredChain | None = None) -> Finding:
    finding = Finding(10)
    tops: dict[str, bytes] = {}
    for number, kind in enumerate(("D", "W"), start=1):
        top = _check_entry(finding, f"10.{number}", bundle, kind, anchors, chain)
        if top is not None:
            tops[kind] = top
    _check_reference_head(finding, bundle, anchors, reference, tops)
    return finding


def _check_entry(finding: Finding, code: str, bundle: Bundle, kind: str, anchors: TrustAnchors,
                 chain: StoredChain | None = None) -> bytes | None:
    """The entry names the document at its position and climbs to a signed head. Returns the
    tree's top hash when the climb succeeds."""
    inclusion = bundle.inclusions.get(kind)
    document = LEDGER_DOCUMENTS[kind](bundle)
    if document is None:
        finding.failed(code, f"The {kind} entry is in the ledger under a signed head", "no witness in the bundle")
        return None
    if inclusion is None:
        finding.unevaluated(code, f"The {kind} entry is in the ledger under a signed head",
                            "the archive has not yet attached this line's inclusion proof (pending)")
        return None
    entry = inclusion.entry
    named, document_hash = entry_names_document(bundle, entry, document)
    finding.check(named, code, f"The ledger's {kind} entry names this document at the position the document names",
                  f"entry {entry[0]}, time {entry[3]}",
                  f"entry {entry[:2]} names {short(entry[2])} but the document hashes to {short(document_hash)}; document says position {document.position}")
    try:
        top = root_from_inclusion(ledger_leaf(entry), entry[0], inclusion.head.size, inclusion.path)
    except ValueError as exc:
        finding.failed(code + "a", "The inclusion proof climbs to the signed head's root", str(exc))
        return None
    _check_head(finding, code, bundle, inclusion.head, anchors, top, chain)
    return top


def _check_head(finding: Finding, code: str, bundle: Bundle, head: HeadView, anchors: TrustAnchors, top: bytes,
                chain: StoredChain | None = None) -> None:
    root = ledger_root(head.size, top)
    tree_ok = head.tree_hash is None or head.tree_hash == top.hex()
    finding.check(root == head.root and tree_ok, code + "a", "The inclusion proof climbs to the signed head's root",
                  f"head of size {head.size}, root {short(head.root)}",
                  f"the proof gives root {short(root)}, the head says {short(head.root)}" if root != head.root
                  else "the head's tree hash is not the proof's top hash")
    signed_title = "The head's signature verifies under the key its key id names, and it names the certificate's protocol version"
    note = cosignature_note(head.statement.get("cosignatures", ()))
    named = key_named(bundle, head.key_id, anchors)
    if named is None:
        finding.failed(code + "b", signed_title, no_key_reason(bundle, head.key_id, anchors) + note)
    else:
        signature_ok = named.key.verifies(head.statement, head.signatures, doubled=bundle.profile.signatures_doubled)
        finding.check(signature_ok and head.protocol_version == bundle.certificate.protocol_version, code + "b", signed_title,
                      f"key id {short(head.key_id)}, from {named.source}" + note,
                      (f"the head's signature does not verify under the key from {named.source}"
                       + half_key_note(bundle, named.key, named.source) if not signature_ok
                       else "the head's protocol version differs from the certificate's") + note)
    if head.proof is None:
        finding.unevaluated(code + "c", "The head's timestamp proof is confirmed", "the head's timestamp proof is not in the bundle")
    else:
        check_proof(finding, code + "c", code + "d", "The head's timestamp proof is for the signed head's exact bytes", head.proof,
                    sha256_hex(enc(head.statement)), "the head", chain)


def _check_reference_head(finding: Finding, bundle: Bundle, anchors: TrustAnchors, reference: ReferenceHead | None,
                          tops: dict[str, bytes]) -> None:
    if reference is None:
        finding.unevaluated("10.3", REFERENCE_TITLE, "no reference head (ledger snapshot or live head) was given")
        return
    old = next((h for h in bundle.heads if h.size == reference.from_size), None)
    old_top = next((tops[kind] for kind, inc in bundle.inclusions.items() if inc.head.size == reference.from_size and kind in tops), None)
    if old is None or old_top is None:
        finding.failed("10.3", REFERENCE_TITLE, f"the certificate carries no verified head of size {reference.from_size}")
        return
    named = _reference_key(bundle, reference, anchors)
    if named is None:
        finding.failed("10.3", REFERENCE_TITLE, "no pinned key answers to the reference head's key id")
        return
    if not named.key.verifies(reference.statement, reference.signatures, doubled=bundle.profile.signatures_doubled):
        finding.failed("10.3", REFERENCE_TITLE, f"the reference head's signature does not verify under the key from {named.source}"
                       + half_key_note(bundle, named.key, named.source))
        return
    try:
        head = LedgerHead.from_mapping(reference.statement)
    except ValidationError as exc:
        finding.unevaluated("10.3", REFERENCE_TITLE, f"the reference head is not a signed ledger head: {exc}")
        return
    ref_size, ref_root = head["size"], head["root"]
    ref_top = bytes.fromhex(head["tree_hash"] or "")
    note = cosignature_note(head.mapping.get("cosignatures", ()))
    if ref_size < old.size:
        finding.unevaluated("10.3", REFERENCE_TITLE, f"the reference (size {ref_size}) is smaller than the certificate's head (size {old.size})" + note)
    elif ref_size == old.size:
        finding.check(ref_root == old.root, "10.3", "A reference head of the same size has the same root", note.lstrip("; "),
                      "a head of the same size with a different root: a split view" + note)
    else:
        extends = verify_consistency(old.size, old_top, ref_size, ref_top, reference.path) and ledger_root(ref_size, ref_top) == ref_root
        finding.check(extends, "10.3", REFERENCE_TITLE, f"size {old.size} -> {ref_size}" + note,
                      "the consistency proof does not show the reference extends the certificate's head" + note)


def _reference_key(bundle: Bundle, reference: ReferenceHead, anchors: TrustAnchors) -> NamedKey | None:
    """The key the reference head's key id names; a statement that names none (not a head at all)
    is tried under the pinned archive key, so that its malformation, not its key, is reported."""
    context = reference.statement.get("protocol_context")
    key_id = context.get("key_id") if isinstance(context, Mapping) else None
    if isinstance(key_id, str) and key_id:
        return key_named(bundle, key_id, anchors)
    return None if anchors.archive_key is None else NamedKey(anchors.archive_key, PINNED_SOURCE)
