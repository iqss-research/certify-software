"""Finding 4: the captured estimates Q rebuild from the capture files to the recorded hash and
count (paper 4.1). A claim that no estimates were captured must rebuild to an empty Q.

For a restricted deposit (paper S3.5) H(Q) is salted, the standalone Q published beside the
certificate stands in for the capture files for a reader who holds the salt file, and a redacted
Q is checked against the full one by a reader who holds both (part 4.2).
"""

from __future__ import annotations

from typing import Any

from .. import constants
from ..bundle import Bundle
from ..enc import EncodingError
from ..hashing import estimates_digest, file_digest, file_salt, sha256_hex
from ..qrecords import parse_lines, q_bytes, redaction_problems, withheld_fields
from ..report import Finding
from .context import SALT_NOT_IN_HAND, Context, salt_missing, short

TITLE = "The captured estimates Q rebuild from the capture files to the recorded hash and count"
PUBLISHED_TITLE = "The Q published beside the certificate is the certified Q, or a redaction of it"


def check_estimates(bundle: Bundle, ctx: Context) -> Finding:
    finding = Finding(4)
    cert = bundle.certificate
    if cert.estimates is None:
        finding.unevaluated("4.1", TITLE, "this bundle carries no capture files and the certificate records no H(Q)")
        return finding
    if not bundle.manifests:
        reason = bundle.withheld("the capture files")
        if reason and bundle.public_estimates is not None:
            _check_standalone_estimates(finding, bundle, ctx, cert.estimates, reason)
        elif reason:
            finding.unevaluated("4.1", TITLE, reason)
        else:
            finding.failed("4.1", TITLE, "the final manifest and the capture files are not in hand (a missing piece, not a mismatch)")
        return finding
    if salt_missing(ctx):
        finding.unevaluated("4.1", TITLE, SALT_NOT_IN_HAND)
        return finding
    records, problems = _capture_records(bundle, ctx)
    if problems:
        finding.failed("4.1", "The captured estimates Q rebuild from the capture files", "; ".join(problems[:5]))
        return finding
    try:
        q = q_bytes(records)
    except EncodingError as exc:
        finding.failed("4.1", "The captured estimates Q rebuild from the capture files", f"a capture record cannot be encoded: {exc}")
        return finding
    digest = estimates_digest(q, ctx.salt)
    finding.check(len(records) == cert.estimates.count and digest == cert.estimates.hash, "4.1", TITLE,
                  f"{len(records)} records, H(Q) = {short(digest)}",
                  f"rebuilt {len(records)} records with H(Q) = {short(digest)}; certificate says {cert.estimates.count} records, {short(cert.estimates.hash)}")
    if ctx.restricted:
        _check_published_against_full(finding, bundle, ctx, records)
    return finding


def _capture_records(bundle: Bundle, ctx: Context) -> tuple[list[dict[str, Any]], list[str]]:
    """Every record of every step's capture file, in run order, plus the problems met."""
    records: list[dict[str, Any]] = []
    problems: list[str] = []
    final = bundle.manifests[-1]
    for step in bundle.certificate.steps:
        path = constants.CAPTURE_FILE_PATTERN.format(i=step.index)
        digest = final.get(path)
        if digest is None:
            if step.capture_file_hash is not None:
                problems.append(f"step {step.index}: the record names a capture file the final manifest lacks")
            continue
        if step.capture_file_hash is not None and step.capture_file_hash != digest:
            problems.append(f"step {step.index}: the record's capture-file hash differs from the manifest's")
        if not bundle.blobs.has(digest):
            problems.append(f"step {step.index}: capture file {path} not stored as bytes")
            continue
        data = bundle.blobs.read(digest)
        if file_digest(path, data, ctx.salt) != digest:
            problems.append(f"step {step.index}: the stored capture file does not hash to its name")
            continue
        step_records, step_problems = parse_lines(data, f"step {step.index}: capture record ")
        records.extend(step_records)
        problems.extend(step_problems)
    return records, problems


# ---- a restricted deposit's published Q (paper S3.5) ------------------------------------------------------------

def _check_standalone_estimates(finding: Finding, bundle: Bundle, ctx: Context, estimates: object, withheld_reason: str) -> None:
    """Without the capture files: a complete standalone Q hashes, under the salt, to the
    certificate's H(Q) with the recorded count and stands in for them. The salt comes from P* when
    it is in hand, else from the salt the archive publishes beside a Q released in full
    (estimates.salt); a redacted Q can be checked only by a reader with the full Q, and a salt
    published beside one is itself a failure, since it lets anyone test guesses of the withheld values."""
    data = bundle.public_estimates
    records, _ = parse_lines(data)
    count = len(records)
    redacted = any(withheld_fields(record) for record in records)
    published_salt = bundle.public_estimates_salt
    q_salt = file_salt(ctx.salt, constants.PUBLIC_ESTIMATES_FILE) if ctx.salt is not None else published_salt
    if q_salt is None:
        finding.unevaluated("4.1", TITLE, f"the Q published beside the certificate ({count} records) is in hand, but {SALT_NOT_IN_HAND}, "
                            f"and no {constants.PUBLIC_ESTIMATES_SALT_FILE} is published beside it; " + withheld_reason)
        return
    if published_salt is not None and published_salt != q_salt:
        finding.failed("4.1", TITLE, f"the published {constants.PUBLIC_ESTIMATES_SALT_FILE} is not the standalone Q's salt under the deposit's salt file")
        return
    if redacted and published_salt is not None:
        finding.failed("4.1", TITLE, f"a salt is published beside a redacted Q ({count} records); the archive publishes {constants.PUBLIC_ESTIMATES_SALT_FILE} "
                       "only beside a Q released in full, since it lets anyone test guesses of the withheld values")
        return
    matches = sha256_hex(q_salt + data) == estimates.hash and count == estimates.count
    source = "the salt file in P*" if ctx.salt is not None else f"its published {constants.PUBLIC_ESTIMATES_SALT_FILE}"
    if matches:
        finding.passed("4.1", TITLE, f"from the standalone Q published beside the certificate, under {source}: {count} records, H(Q) = {short(estimates.hash)}")
    elif redacted:
        finding.unevaluated("4.1", TITLE, f"the published Q ({count} records) is redacted, so it does not hash to H(Q); the full Q is restricted; "
                            + withheld_reason)
    else:
        finding.failed("4.1", TITLE, f"the published Q ({count} records) does not hash, under {source}, to the certificate's H(Q) "
                       f"{short(estimates.hash)} with its count {estimates.count}")


def _check_published_against_full(finding: Finding, bundle: Bundle, ctx: Context, full: list[dict[str, Any]]) -> None:
    """Part 4.2, for a reader who holds the full Q: the published Q equals it, or differs only in
    withheld values whose hiding commitments are the full values'."""
    data = bundle.public_estimates
    if data is None:
        finding.unevaluated("4.2", PUBLISHED_TITLE, "no Q is published beside this certificate (the author's disclosure review released none)")
        return
    published, problems = parse_lines(data, "published Q, ")
    if problems:
        finding.failed("4.2", PUBLISHED_TITLE, "; ".join(problems[:3]))
        return
    problems = redaction_problems(full, published, ctx.salt)
    withheld = sum(len(withheld_fields(record)) for record in published)
    finding.check(not problems, "4.2", PUBLISHED_TITLE,
                  f"{len(published)} records published" + (f", {withheld} value(s) withheld as hiding commitments" if withheld else ", none withheld"),
                  "; ".join(problems[:3]))
