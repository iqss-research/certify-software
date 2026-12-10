"""What one finding learns and a later one uses, and the small helpers several findings share."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .. import constants
from ..audit import AuditResult
from ..bundle import Bundle, ReceiptView
from ..coverage import bytes_in_hand
from ..hashing import file_digest, salt_of, sha256_hex, short_digest
from ..registry import Registry
from ..signatures import Signatures
from ..spellings import CURRENT, Spellings, from_capsule


@dataclass
class Context:
    package_files: dict[str, bytes] | None = None               # P* in hand (finding 1)
    audit: AuditResult | None = None                            # the dependency audit re-run on P* (finding 1; read by finding 5)
    recomputed_group_hashes: tuple[str, str, str, str] | None = None     # (finding 1; read by finding 6)
    tier: str | None = None                                     # tau recomputed (finding 5)
    marks: list[str] | None = None                              # the exception marks recomputed (finding 5; read by the archive's gate)
    restricted: bool = False                                    # a restricted deposit (paper S3.5): every per-file hash is salted
    salt: bytes | None = None                                   # its salt file R, when P* is in hand (finding 1)
    closure_report: Mapping[str, Any] | None = None             # the closure report as read by finding 5 (the re-execution check judges T2 against it)
    registry: Registry | None = None                            # the public package registries, when the reader allows the network (finding 5.9a)
    spellings: Spellings = CURRENT                              # the spellings the certificate was written under (rulebook.spellings; learned first)


def learn_spellings(bundle: Bundle, ctx: Context) -> str:
    """Before any finding: the spellings the certificate's kappa names, so every recomputation uses
    the rules the certificate was written under (2026-10-21); the line for the report."""
    ctx.spellings, note = from_capsule(bundle.certificate.environment)
    return note


SALT_NOT_IN_HAND = ("the per-file hashes of this restricted deposit are salted under the salt file inside P*, "
                    "which is not in hand")


def learn_restriction(bundle: Bundle, ctx: Context) -> None:
    """Finding 1 records whether the deposit is restricted and, when P* is in hand, its salt file:
    from P* itself, else from the first manifest (R is in every manifest, paper S9), else from the
    archive's access note."""
    if ctx.package_files is not None:
        ctx.salt = salt_of(ctx.package_files)
        ctx.restricted = ctx.salt is not None
    elif bundle.manifests:
        ctx.restricted = constants.SALT_FILE_PATH in bundle.manifests[0]
    elif bundle.access is not None:
        ctx.restricted = bundle.access.restricted


def salt_missing(ctx: Context) -> bool:
    """A restricted deposit whose salt is not in hand: no hiding commitment can be recomputed."""
    return ctx.restricted and ctx.salt is None


def blob_intact(bundle: Bundle, ctx: Context, path: str, digest: str) -> bool:
    """The blob named `digest` is in hand and its bytes hash, under the deposit's rule, to that
    name for a file at `path` (a restricted deposit names its blobs by their hiding commitments)."""
    return bundle.blobs.has(digest) and file_digest(path, bundle.blobs.read(digest), ctx.salt) == digest


short = short_digest        # the findings' name for it


def bytes_available(bundle: Bundle, ctx: Context, path: str, digest: str) -> bool:
    """Whether the bytes of a manifest entry are in hand: as a stored blob, or as the deposited
    file itself when it is unchanged since deposit (paper 3.2, re-execution coverage)."""
    return bytes_in_hand(bundle.blobs, ctx.package_files, ctx.salt)(path, digest)


def receipt_signs_report(receipt: ReceiptView, report: bytes) -> bool:
    """The closure hash the receipt signs is the hash of the closure report in hand (paper 2.2)."""
    return receipt.closure_hash == sha256_hex(report)


@dataclass(frozen=True)
class LedgerDocument:
    """The D or W document a ledger entry should name: its statement, its signatures, and the
    ledger position the document itself names."""
    kind: str
    statement: Mapping[str, Any]
    signatures: Signatures
    position: int


def receipt_document(bundle: Bundle) -> LedgerDocument:
    receipt = bundle.receipt
    return LedgerDocument("D", receipt.statement, receipt.signatures, receipt.ledger_position)


def witness_document(bundle: Bundle) -> LedgerDocument | None:
    """None when the bundle carries no witness (the archive's gate, before W is signed)."""
    witness = bundle.witness
    return None if witness is None else LedgerDocument("W", witness.statement, witness.signatures, witness.ledger_position)


LEDGER_DOCUMENTS = {"D": receipt_document, "W": witness_document}


def entry_names_document(bundle: Bundle, entry: list[Any], document: LedgerDocument) -> tuple[bool, str]:
    """Whether the ledger entry (i, kind, H(enc(doc)), t_i) names this document at the position the
    document names, and the document hash the profile's spelling gives (paper eq. 6)."""
    document_hash = bundle.profile.ledger_document_hash(document.statement, document.signatures)
    return entry[0] == document.position and entry[1] == document.kind and entry[2] == document_hash, document_hash
