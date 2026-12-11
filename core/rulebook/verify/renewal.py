"""Part 8.3 of finding 8: the renewals under a successor hash function this bundle is under
(paper S8, "Renewal": while SHA-256 still stands the archive re-timestamps the stored evidence
under a successor function; renewal.md).

For each renewal the bundle carries (renewals/<position>.json), four parts: the statement is well
formed and signed under the key its key id names; every object of this bundle it lists, found by
its role among the bytes in hand, hashes under the successor function to the digest its leaf
names and its path climbs to the renewal's root; the timestamp reads from the statement's digest
under that function; and, with the stored header chain, the timestamp's attestation reaches its
block. An object not in hand (withheld, or carried elsewhere, as a container image is) leaves the
object part unevaluated, never failed; an object in hand that hashes to something else fails it.
A bundle under no renewal passes 8.3 outright: none is required while SHA-256 stands.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from ..bundle import Bundle, RenewalObject, RenewalView
from ..enc import enc
from ..hashing import digest_under, hash_function, sha256_hex
from ..merkle import renewal_leaf, renewal_root, root_from_inclusion
from ..objects import SignedStatement
from ..objects.renewal import (
    ROLE_BLOB,
    ROLE_CERTIFICATE,
    ROLE_CERTIFICATE_PROOF,
    ROLE_CLOSURE_REPORT,
    ROLE_CONTAINER_IMAGE,
    ROLE_CUSTODY,
    ROLE_KEYLOG_ENTRY,
    ROLE_MANIFESTS,
    ROLE_PACKAGE,
    ROLE_PUBLIC_ESTIMATES,
    ROLE_RECEIPT,
    ROLE_RECEIPT_PROOF,
    ROLE_SEED_SENSITIVITY,
    ROLE_SUPERSEDED_RECEIPT,
    ROLE_SUPERSEDED_RECEIPT_PROOF,
    ROLE_WITNESS,
)
from ..pack import pack
from ..report import Finding
from ..signatures import Signatures
from .chain import StoredChain
from .context import short
from .keys import TrustAnchors, half_key_note, key_named, no_key_reason
from .proof_parts import check_bare_proof

NONE_CARRIED = "The bundle is under no renewal; none is required while SHA-256 stands"


def check_renewals(finding: Finding, bundle: Bundle, chain: StoredChain | None, anchors: TrustAnchors | None) -> None:
    if not bundle.renewals:
        finding.passed("8.3", NONE_CARRIED, "the archive renews on its own schedule, and bundles served afterwards carry the renewal")
        return
    in_hand = InHand(bundle)
    carried = {_document_hash(r): r.position for r in bundle.renewals}
    for k, renewal in enumerate(bundle.renewals):
        code = f"8.{3 + k}"
        _check_statement(finding, code + "a", bundle, renewal, anchors, carried)
        _check_objects(finding, code + "b", bundle, renewal, in_hand)
        digest = digest_under(renewal.hash_name, enc(renewal.statement))
        check_bare_proof(finding, code + "c", code + "d", f"{_name(renewal)}: the timestamp reads from the statement's {renewal.hash_name} digest",
                         renewal.proof, digest, renewal.hash_name, "the renewal statement", chain)


def _name(renewal: RenewalView) -> str:
    return f"Renewal at ledger line {renewal.position} under {renewal.hash_name}"


def _document_hash(renewal: RenewalView) -> str:
    return SignedStatement(renewal.statement, renewal.signatures.ed25519, renewal.signatures.mldsa87).document_hash()


def _check_statement(finding: Finding, code: str, bundle: Bundle, renewal: RenewalView, anchors: TrustAnchors | None,
                     carried: Mapping[str, int]) -> None:
    title = f"{_name(renewal)}: the statement is signed under the key its key id names"
    previous = ("the first renewal" if renewal.previous is None
                else f"follows the renewal at ledger line {carried[renewal.previous]}" if renewal.previous in carried
                else f"follows a renewal this bundle does not carry ({short(renewal.previous)})")
    facts = f"{renewal.size} leaves, root {short(renewal.root)}, public record {renewal.renewal.record}; {previous}"
    if anchors is None:
        finding.unevaluated(code, title, f"no key pinned; {facts}")
        return
    named = key_named(bundle, renewal.key_id, anchors)
    if named is None:
        finding.failed(code, title, no_key_reason(bundle, renewal.key_id, anchors))
        return
    finding.check(named.key.verifies(renewal.statement, renewal.signatures, doubled=bundle.profile.signatures_doubled), code, title,
                  f"key id {short(renewal.key_id)}, from {named.source}; {facts}",
                  f"the signature does not verify under the key from {named.source}" + half_key_note(bundle, named.key, named.source))


def _check_objects(finding: Finding, code: str, bundle: Bundle, renewal: RenewalView, in_hand: "InHand") -> None:
    title = f"{_name(renewal)}: every listed object in hand hashes under {renewal.hash_name} to its leaf, and the leaf's path reaches the root"
    if not renewal.objects:
        finding.unevaluated(code, title, "the archive listed no object of this bundle under this renewal")
        return
    hash = hash_function(renewal.hash_name)
    mismatches: list[str] = []
    absent: list[str] = []
    verified: list[str] = []
    for obj in renewal.objects:
        data = in_hand.bytes_for(obj)
        if data is None:
            absent.append(obj.role)
            continue
        digest = hash(data).hex()
        if digest != obj.digest:
            mismatches.append(f"{obj.role} hashes to {short(digest)}, the leaf names {short(obj.digest)}")
            continue
        if sha256_hex(data) != obj.name:
            mismatches.append(f"{obj.role}'s SHA-256 is not the name the leaf carries ({short(obj.name)})")
            continue
        leaf = renewal_leaf([obj.kind, obj.name, obj.digest], hash)
        try:
            top = root_from_inclusion(leaf, obj.index, renewal.size, obj.path, hash)
        except ValueError as exc:
            mismatches.append(f"{obj.role}: {exc}")
            continue
        if renewal_root(renewal.size, top, hash) != renewal.root:
            mismatches.append(f"{obj.role}: its path does not reach the renewal's root")
            continue
        verified.append(obj.role)
    if mismatches:
        finding.failed(code, title, "; ".join(mismatches[:5]) + (f"; and {len(mismatches) - 5} more" if len(mismatches) > 5 else ""))
        return
    summary = f"{len(verified)} of {len(renewal.objects)} listed objects verified ({_roles(verified)})"
    if absent:
        withheld = bundle.withheld("the evidence set")
        finding.unevaluated(code, title, f"{summary}; not in hand: {_roles(absent)}" + (f" ({withheld})" if withheld else ""))
    else:
        finding.passed(code, title, summary)


def _roles(roles: list[str]) -> str:
    counted: dict[str, int] = {}
    for role in roles:
        plain = role.split(" ")[0] if role.startswith(("transcript ", "head ")) and not role.endswith("proof") else role
        plain = "head proof" if role.startswith("head ") and role.endswith("proof") else plain
        plain = "renewal proof" if role.startswith("renewal ") and role.endswith("proof") else plain
        counted[plain] = counted.get(plain, 0) + 1
    return ", ".join(f"{n} {name}s" if n > 1 else name for name, n in counted.items())


class InHand:
    """The bundle's bytes by the role a renewal entry names them, and by SHA-256 for the roles with
    many members (key-log entries, blobs), built once per check."""

    def __init__(self, bundle: Bundle):
        self.bundle = bundle
        self._by_sha256: dict[str, bytes] | None = None

    def bytes_for(self, obj: RenewalObject) -> bytes | None:
        bundle, role = self.bundle, obj.role
        if role == ROLE_CERTIFICATE:
            return bundle.certificate.raw_bytes
        if role == ROLE_RECEIPT:
            return _signed_bytes(bundle.receipt.statement, bundle.receipt.signatures)
        if role == ROLE_WITNESS:
            return None if bundle.witness is None else _signed_bytes(bundle.witness.statement, bundle.witness.signatures)
        if role == ROLE_SUPERSEDED_RECEIPT:
            dead = bundle.superseded_receipt
            return None if dead is None else _signed_bytes(dead.statement, dead.signatures)
        if role == ROLE_SUPERSEDED_RECEIPT_PROOF:
            return bundle.superseded_receipt_proof
        if role == ROLE_CUSTODY:
            return None if bundle.custody is None else _signed_bytes(bundle.custody.statement, bundle.custody.signatures)
        if role == ROLE_RECEIPT_PROOF:
            return bundle.receipt_proof
        if role == ROLE_CERTIFICATE_PROOF:
            return bundle.certificate_proof
        if role == ROLE_PACKAGE:
            return None if bundle.package_files is None else pack(bundle.package_files)
        if role == ROLE_MANIFESTS:
            return _manifests_bytes(bundle.manifests) if bundle.manifests else None
        if role == ROLE_CLOSURE_REPORT:
            return bundle.closure_report
        if role == ROLE_SEED_SENSITIVITY:
            return bundle.seed_sensitivity
        if role == ROLE_PUBLIC_ESTIMATES:
            return bundle.public_estimates
        if role == ROLE_CONTAINER_IMAGE:
            return None                                 # served apart from the bundle; its bytes are not in hand
        if role.startswith("transcript "):
            index = role.removeprefix("transcript ")
            return bundle.transcripts.get(int(index)) if index.isdigit() else None
        if role.startswith("head "):
            size = role.removeprefix("head ").removesuffix(" proof")
            head = next((h for h in bundle.heads if size.isdigit() and h.size == int(size)), None)
            if head is None:
                return None
            return head.proof if role.endswith(" proof") else _signed_bytes(head.statement, head.signatures)
        if role.startswith("renewal ") and role.endswith(" proof"):
            position = role.removeprefix("renewal ").removesuffix(" proof")
            earlier = next((r for r in bundle.renewals if position.isdigit() and r.position == int(position)), None)
            return None if earlier is None else earlier.proof
        if role == ROLE_BLOB and bundle.blobs.has(obj.name):
            return bundle.blobs.read(obj.name)
        if role in (ROLE_BLOB, ROLE_KEYLOG_ENTRY):
            return self.by_sha256().get(obj.name)
        return None

    def by_sha256(self) -> dict[str, bytes]:
        """The many-membered pieces by the SHA-256 of their bytes: every blob (a restricted deposit's
        are filed under salted names) and every key-log entry."""
        if self._by_sha256 is None:
            index: dict[str, bytes] = {}
            for name in self.bundle.blobs.names():
                data = self.bundle.blobs.read(name)
                index[sha256_hex(data)] = data
            for entry in self.bundle.keylog_entries:
                data = _signed_bytes(entry.statement, entry.signatures)
                index[sha256_hex(data)] = data
            self._by_sha256 = index
        return self._by_sha256


def _signed_bytes(statement: Mapping[str, Any], signatures: Signatures) -> bytes:
    """enc({statement, signatures}): the bytes a ledger document, a head or a custodian statement is stored as."""
    return enc(SignedStatement(statement, signatures.ed25519, signatures.mldsa87).to_mapping())


def _manifests_bytes(manifests: list[dict[str, str]]) -> bytes:
    """The manifests as the archive stored them in one blob: the list of path -> hash objects, keys sorted."""
    return json.dumps(manifests, sort_keys=True).encode("utf-8")
