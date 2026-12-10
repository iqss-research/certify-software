"""Finding 6: the receipt D: nonce, seed, signature, and the deposit it names (paper 4.1).

s recomputed from nu; D's signature under the key its key id names; the recognized build;
H(P*) by packing the deposit in hand; the deposit identifier; the four group hashes; the
closure hash; the protocol version, schema hash and predecessor. (That the ledger's D entry
names this receipt is finding 10's, since the appendix of 2 October 2026.)
"""

from __future__ import annotations

from .. import constants
from ..bundle import Bundle, CertificateView, ReceiptView
from ..hashing import deposit_id, is_hex64, sha256_hex
from ..objects.pieces import ToolBuild
from ..pack import PackError, pack_hash
from ..report import Finding
from ..seeds import NONCE_LENGTHS, chain_anchor, nonce_context, seed_from_nonce, verify_nonce
from ..vrf import VRFError
from .context import Context, receipt_signs_report, short
from .keys import TrustAnchors, governing_entry, half_key_note, key_named, no_key_reason

PACKAGE_TITLE = "H(P*) recomputed by packing the deposit equals the receipt's"
ID_TITLE = "The deposit identifier recomputes from H(P*) and the version"
CLOSURE_TITLE = "The closure hash the receipt signs is the hash of the closure report"
SCHEMA_TITLE = "The receipt and the certificate name the printed version-1 schema hash"


def check_receipt(bundle: Bundle, ctx: Context, anchors: TrustAnchors) -> Finding:
    finding = Finding(6)
    cert, receipt = bundle.certificate, bundle.receipt
    _check_seed(finding, cert, receipt)
    _check_seed_proof(finding, bundle, receipt, anchors)
    _check_chain_link(finding, bundle, receipt, anchors)
    _check_signature(finding, bundle, receipt, anchors)
    _check_tool_build(finding, bundle, cert, receipt, anchors)
    _check_package_hash(finding, bundle, receipt)
    _check_deposit_id(finding, bundle, receipt)
    _check_group_hashes(finding, ctx, receipt)
    _check_closure_hash(finding, bundle, receipt)
    _check_version_schema_predecessor(finding, cert, receipt)
    return finding


def _is_nonce(value: object) -> bool:
    return isinstance(value, str) and len(value) % 2 == 0 and len(value) // 2 in NONCE_LENGTHS and all(c in "0123456789abcdef" for c in value)


def _check_seed_proof(finding: Finding, bundle: Bundle, receipt: ReceiptView, anchors: TrustAnchors) -> None:
    """6.1a: the seed proof phi verifies under the public seed key the key log lists for the receipt's
    key id and yields the receipt's nonce (paper S4.1, finding 6; S7.2). Its validity at t_D is 6.3's."""
    title = "The seed proof verifies under the key log's seed key and yields the receipt's nonce"
    if receipt.seed_proof is None:
        finding.unevaluated("6.1a", title, "the receipt carries no seed proof (issued before the seed became verifiable, 12 October 2026)")
        return
    entry, source = governing_entry(bundle, receipt.key_id, anchors)
    if entry is None:
        finding.unevaluated("6.1a", title, "no key-log entry for the receipt's key is in hand")
        return
    gamma = nonce_context(receipt.id, receipt.package_hash, receipt.key_id, receipt.freshness_pulse)
    try:
        nu = verify_nonce(bytes.fromhex(entry.seed_public_key), gamma, bytes.fromhex(receipt.seed_proof))
    except (VRFError, ValueError) as exc:
        finding.failed("6.1a", title, f"the proof does not verify: {exc}")
        return
    finding.check(nu.hex() == receipt.nonce, "6.1a", title, f"seed key from {source}",
                  "the proof is valid but yields a nonce other than the one the receipt records")


def _link_bytes(receipt: ReceiptView) -> bytes | None:
    return bytes.fromhex(receipt.chain_link) if receipt.chain_link is not None else None


def _check_seed(finding: Finding, cert: CertificateView, receipt: ReceiptView) -> None:
    """6.1: s recomputes from nu and the chain link (the one-way chain, December 2026; every version-1
    receipt carries one, the earlier implementation's none), by the public rule (paper S7.2)."""
    link = _link_bytes(receipt)
    s = seed_from_nonce(bytes.fromhex(receipt.nonce), link) if _is_nonce(receipt.nonce) else None
    finding.check(s is not None and s == receipt.seed == cert.seed and cert.nonce == receipt.nonce, "6.1",
                  "The seed recomputes from the nonce and the certificate carries the receipt's nonce and seed",
                  f"s = {s}",
                  f"from nu{' and the chain link' if link is not None else ''} the rule gives {s}; the receipt says {receipt.seed}, "
                  f"the certificate {cert.seed}"
                  + ("" if cert.nonce == receipt.nonce else "; the certificate's nonce differs from the receipt's"))


def _check_chain_link(finding: Finding, bundle: Bundle, receipt: ReceiptView, anchors: TrustAnchors) -> None:
    """6.1b: the receipt's chain link chi_l, hashed forward l times, reaches the anchor chi_0 the key
    log names beside the seed key (paper S7.2, the one-way chain; DRAFT, December 2026). Every
    version-1 key has an anchor and every version-1 receipt a link (the objects require them); the
    earlier implementation's bundles carry no key log, so the part stays unevaluated there."""
    title = "The receipt's chain link hashes forward to the anchor the key log names for its key"
    entry, source = governing_entry(bundle, receipt.key_id, anchors)
    if entry is None:
        finding.unevaluated("6.1b", title, "no key-log entry for the receipt's key is in hand")
        return
    if receipt.chain_link is None or receipt.chain_index is None:
        finding.failed("6.1b", title, f"the key-log entry ({source}) names a chain anchor, but the receipt carries no link")
        return
    finding.check(chain_anchor(bytes.fromhex(receipt.chain_link), receipt.chain_index).hex() == entry.seed_chain_anchor, "6.1b", title,
                  f"link {receipt.chain_index} reaches the anchor from {source}",
                  f"link {receipt.chain_index} does not hash forward to the anchor the key log names")


def _check_signature(finding: Finding, bundle: Bundle, receipt: ReceiptView, anchors: TrustAnchors) -> None:
    title = "The receipt's signature verifies under the key its key id names"
    named = key_named(bundle, receipt.key_id, anchors)
    if named is None:
        finding.failed("6.2", title, no_key_reason(bundle, receipt.key_id, anchors))
    else:
        spelling = " (profile spelling: hash of the PEM text)" if bundle.profile.key_id_over_pem_text else ""
        finding.check(named.key.verifies(receipt.statement, receipt.signatures, doubled=bundle.profile.signatures_doubled), "6.2", title,
                      f"key id {short(receipt.key_id)}, from {named.source}{spelling}",
                      f"the signature does not verify under the key from {named.source}" + half_key_note(bundle, named.key, named.source))
    entry, _ = governing_entry(bundle, receipt.key_id, anchors)
    finding.unevaluated("6.3", "The signing key was valid at the receipt's confirmed time t_D",
                        "needs t_D, the block time of the receipt's proof, which the bundle cannot show offline"
                        + ("" if entry is not None else "; and no key-log entry for this key is in hand"))


def _check_tool_build(finding: Finding, bundle: Bundle, cert: CertificateView, receipt: ReceiptView, anchors: TrustAnchors) -> None:
    title = "The receipt's recognized build equals the capsule's"
    if receipt.tool_build is None or cert.tool_build is None:
        finding.unevaluated("6.4", title, "the receipt or the capsule carries no build")
    else:
        finding.check(receipt.tool_build == cert.tool_build, "6.4", title, f"{receipt.tool_build[0]} {short(receipt.tool_build[1])}",
                      f"receipt {receipt.tool_build}, capsule {cert.tool_build}")
    listed_title = "The build is in the key log's recognized list for the receipt's key"
    entry, source = governing_entry(bundle, receipt.key_id, anchors)
    if receipt.tool_build is None:
        finding.unevaluated("6.5", listed_title, "the receipt carries no build")
    elif entry is None:
        finding.unevaluated("6.5", listed_title, "no key-log entry for the receipt's key is in hand")
    else:
        version, digest = receipt.tool_build
        finding.check(entry.build_listed(ToolBuild(version, digest)), "6.5", listed_title, f"{version} {short(digest)}, read from {source}",
                      f"build {version} {short(digest)} is not in the entry's recognized list ({source})")
    finding.unevaluated("6.5a", "The build's recognition interval covers t_D", "needs t_D, the block time of the receipt's proof")


def _check_package_hash(finding: Finding, bundle: Bundle, receipt: ReceiptView) -> None:
    if bundle.package_files is None:
        finding.unevaluated("6.6", PACKAGE_TITLE, "no packed replication dataset is in hand" + bundle.profile.package_absent_note)
        return
    try:
        h_p = pack_hash(bundle.package_files)
    except PackError as exc:
        finding.failed("6.6", PACKAGE_TITLE, f"the deposit cannot be packed: {exc}")
        return
    finding.check(h_p == receipt.package_hash, "6.6", PACKAGE_TITLE, f"H(P*) = {short(h_p)}",
                  f"packed {short(h_p)}, receipt says {short(receipt.package_hash)}")


def _check_deposit_id(finding: Finding, bundle: Bundle, receipt: ReceiptView) -> None:
    if not bundle.profile.deposit_id_rule_published:
        finding.unevaluated("6.7", ID_TITLE, f"the profile spells the identifier as 16 characters ({receipt.id}) by a rule the schema does not publish")
        return
    expected = deposit_id(receipt.package_hash, receipt.protocol_version) if is_hex64(receipt.package_hash) else None
    finding.check(expected == receipt.id, "6.7", ID_TITLE, short(receipt.id),
                  f"H(enc([H(P*), v])) = {short(expected)}, receipt says {receipt.id}")


def _check_group_hashes(finding: Finding, ctx: Context, receipt: ReceiptView) -> None:
    title = "The receipt's four group hashes equal the recomputed ones"
    if ctx.recomputed_group_hashes is None:
        finding.unevaluated("6.8", title, "not all four were recomputed in finding 1")
        return
    finding.check(receipt.group_hashes == ctx.recomputed_group_hashes, "6.8", title, "",
                  f"receipt {[short(h) for h in receipt.group_hashes]}, recomputed {[short(h) for h in ctx.recomputed_group_hashes]}")


def _check_closure_hash(finding: Finding, bundle: Bundle, receipt: ReceiptView) -> None:
    if receipt.closure_hash is None:
        finding.unevaluated("6.9", CLOSURE_TITLE, "the receipt carries no closure hash")
    elif bundle.closure_report is None:
        reason = bundle.withheld("the closure report")
        if reason:
            finding.unevaluated("6.9", CLOSURE_TITLE, reason)
        else:
            finding.failed("6.9", CLOSURE_TITLE, "the closure report is absent (a missing piece, not a mismatch)")
    else:
        finding.check(receipt_signs_report(receipt, bundle.closure_report), "6.9", CLOSURE_TITLE, "",
                      f"report {short(sha256_hex(bundle.closure_report))}, receipt {short(receipt.closure_hash)}")


def _check_version_schema_predecessor(finding: Finding, cert: CertificateView, receipt: ReceiptView) -> None:
    finding.check(receipt.protocol_version == cert.protocol_version, "6.11", "The receipt and the certificate name the same protocol version",
                  receipt.protocol_version, f"receipt {receipt.protocol_version!r}, certificate {cert.protocol_version!r}")
    if receipt.schema is None or cert.schema is None:
        finding.unevaluated("6.12", SCHEMA_TITLE, "the schema hash is printed only at publication; "
                            + ("neither carries one" if receipt.schema is None and cert.schema is None else "one of them carries none"))
    elif constants.SCHEMA_HASH_PLACEHOLDER is None:
        finding.check(receipt.schema == cert.schema, "6.12", "The receipt and the certificate name the same schema hash",
                      short(receipt.schema), f"receipt {short(receipt.schema)}, certificate {short(cert.schema)}")
        finding.unevaluated("6.13", "That schema hash is the printed version-1 hash", "not yet printed")
    else:
        finding.check(receipt.schema == cert.schema == constants.SCHEMA_HASH_PLACEHOLDER, "6.12", SCHEMA_TITLE, "", "mismatch")
    finding.check(receipt.predecessor == cert.predecessor, "6.14",
                  "The certificate's predecessor is the one signed in the receipt, or both record absence",
                  "none" if receipt.predecessor is None else short(receipt.predecessor),
                  f"receipt {receipt.predecessor}, certificate {cert.predecessor}")
