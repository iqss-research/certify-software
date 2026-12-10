"""Finding 7: the witness W, the archive's signature over this certificate (paper 4.1).

Its signature under the key the key log names (a log the pinned root signs) or the pinned
archive key; that it binds H(enc(rho)); that it names the same protocol version and schema hash
as the receipt and the certificate; the submitting account; and that the key-log entries the
bundle carries are the root's.
"""

from __future__ import annotations

from ..bundle import Bundle
from ..hashing import sha256_hex
from ..report import Finding
from .context import short
from .. import constants
from ..declarations import DeclarationError, declarations
from .keys import TrustAnchors, check_key_log, custodian_key_named, half_key_note, key_named, no_key_reason

CUSTODY_TITLE = "A secure facility's custodian statement, where held files require one, is signed by a recognized custodian and names this certificate"


def check_witness(bundle: Bundle, anchors: TrustAnchors) -> Finding:
    finding = Finding(7)
    witness, receipt, cert = bundle.witness, bundle.receipt, bundle.certificate
    if witness is None:
        finding.failed("7.1", "The witness is in the bundle", "no witness: the archive has not signed this certificate")
        return finding
    title = "The witness's signature verifies under the key its key id names"
    named = key_named(bundle, witness.key_id, anchors)
    if named is None:
        finding.failed("7.1", title, no_key_reason(bundle, witness.key_id, anchors))
    else:
        finding.check(named.key.verifies(witness.statement, witness.signatures, doubled=bundle.profile.signatures_doubled), "7.1", title,
                      f"key id {short(witness.key_id)}, from {named.source}",
                      f"the signature does not verify under the key from {named.source}" + half_key_note(bundle, named.key, named.source))
    finding.unevaluated("7.2", "The signing key was valid at t_W, the confirmed time of the head covering the witness's entry",
                        "needs t_W: the covering head's proof is pending, or its block time cannot be shown offline")
    certificate_hash = sha256_hex(cert.raw_bytes)
    finding.check(witness.H_enc_rho == certificate_hash, "7.3", "The witness binds H(enc(rho)), the hash of the certificate's exact bytes",
                  short(certificate_hash),
                  f"witness names {short(witness.H_enc_rho)}, the certificate in hand hashes to {short(certificate_hash)}")
    finding.check(witness.protocol_version == receipt.protocol_version == cert.protocol_version, "7.4",
                  "The witness names the same protocol version as the receipt and the certificate", witness.protocol_version,
                  f"witness {witness.protocol_version!r}, receipt {receipt.protocol_version!r}, certificate {cert.protocol_version!r}")
    schema_title = "The witness names the same schema hash as the receipt and the certificate"
    if witness.schema is None:
        finding.unevaluated("7.5", schema_title, "the witness carries no schema hash")
    else:
        finding.check(witness.schema == receipt.schema == cert.schema, "7.5", schema_title, "", "mismatch")
    submitter_title = "The witness records the account that submitted the certificate"
    if witness.submitter is None:
        finding.unevaluated("7.6", submitter_title, "this profile's witness carries no submitter")
    else:
        finding.check(bool(witness.submitter), "7.6", submitter_title, witness.submitter, "empty")
    check_key_log(finding, "7.7", bundle, anchors)
    _check_custody(finding, bundle, anchors)
    return finding


def custody_required(bundle: Bundle) -> bool:
    """Whether the certificate declares files a secure facility holds (a locator `held:<custodian>/...`
    with a custodian other than the author), which the paper's S3.5 makes a custodian statement
    answer for. Read from the certificate's declared externals, which hold the locators."""
    for entry in bundle.certificate.audit.external:
        locator = entry[0] if isinstance(entry, (list, tuple)) and entry else None
        if isinstance(locator, str) and locator.startswith(constants.HELD_LOCATOR_PREFIX):
            custodian = locator[len(constants.HELD_LOCATOR_PREFIX):].partition("/")[0]
            if custodian != constants.AUTHOR_CUSTODIAN:
                return True
    return False


def _check_custody(finding: Finding, bundle: Bundle, anchors: TrustAnchors) -> None:
    required = custody_required(bundle)
    custody = bundle.custody
    if custody is None:
        if required:
            finding.failed("7.8", CUSTODY_TITLE, "the certificate declares facility-held files and the bundle carries no custodian statement")
        else:
            finding.passed("7.8", CUSTODY_TITLE, "no facility-held files, none required")
        return
    problems: list[str] = []
    certificate_hash = sha256_hex(bundle.certificate.raw_bytes)
    if custody.certificate_hash != certificate_hash:
        problems.append(f"the statement names {short(custody.certificate_hash)}, this certificate is {short(certificate_hash)}")
    named = custodian_key_named(bundle, custody.key_id, anchors)
    if named is None:
        if anchors.root_key is None:
            finding.unevaluated("7.8", CUSTODY_TITLE, "a custodian's key comes only through the root-signed key log; no root key is pinned"
                                + (f"; {problems[0]}" if problems else ""))
            return
        problems.append(f"the root-signed key log names no recognized custodian with key id {short(custody.key_id)}")
    elif not named.key.verifies(custody.statement, custody.signatures, doubled=bundle.profile.signatures_doubled):
        problems.append(f"the signature does not verify under the custodian key the key log names ({custody.custody.custodian_name})")
    failed = custody.custody.failed_findings
    if failed:
        problems.append(f"the custodian reports failed finding(s) {failed}, which the archive should have refused")
    finding.check(not problems, "7.8", CUSTODY_TITLE,
                  f"{custody.custody.custodian_name}, retention until {custody.custody.retention_until}", "; ".join(problems))
    finding.unevaluated("7.8a", "The custodian's key was recognized at t_W", "needs t_W, the covering head's confirmed block time")
