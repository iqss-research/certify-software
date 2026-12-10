"""The Replication Certificate metadata field's values, from what the archive knows about one
deposit (paper Appendix B, "The certification metadata field"), and the publication line's
document. The values come from the schema's own objects: the receipt D, the certificate rho, the
witness W and the archive's submission state; what is not known yet is left out rather than
guessed, and the same values are written again when more is known. How a repository stores them
(a protected block, ordinary fields) is the connector's side.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from rulebook import constants
from rulebook.spot import summary
from rulebook.tiers import parse_number

TIER_VOCABULARY = set(constants.TIERS) - {"TF"}
EXCEPTION_VOCABULARY = ("none", *constants.EXCEPTION_MARKS)
MULTI_VALUED = ("certificateExceptionMark",)
VOCABULARY_FIELDS = ("certificateTier", "certificateExceptionMark")
MUTABLE_FIELDS = ("certificateState",)         # left out of the publication line's document (paper Appendix B)

# the field's children in the block's order, each with the label a plain-text shape prints (paper Appendix B)
FIELD_LABELS: dict[str, str] = {
    "certificateHash": "Certificate fingerprint",
    "certificateURL": "Certificate bundle",
    "certificateTreeHash": "Certified files fingerprint",
    "certificateReceiptHash": "Receipt fingerprint",
    "certificateArchive": "Issuing archive",
    "certificateKeyId": "Archive key id",
    "certificateTier": "Repeatability grade",
    "certificateExceptionMark": "Exception mark",
    "certificateReceiptLine": "Ledger line of the receipt",
    "certificateWitnessLine": "Ledger line of the witness",
    "certificateProtocolVersion": "Protocol version",
    "certificateSchemaHash": "Schema fingerprint",
    "certificateState": "Archive state",
    "certificateSensitivityState": "Seed sensitivity",
    "certificateSensitivityCoverage": "Seed sensitivity coverage",
    "certificateSensitivityMovement": "Largest seed movement, in standard errors",
    "certificateEstimateCount": "Captured estimates",
    "certificateEmittedCount": "Author-emitted estimates",
    "certificateLoopCount": "Estimates excluded as repeated identities",
    "certificateArtifactCount": "Compiled artifacts without a registry digest",
    "certificateCoverage": "Re-execution coverage",
    "certificateOversizeCount": "Oversize outputs",
    "certificateSpotCheck": "Spot-checks of saved files",
    "certificateCustodian": "Custodian of held files",
    "certificateCustodyUntil": "Held files kept until",
}
Values = dict[str, Any]          # child field name -> text, or a list of texts for a multi-valued child
Put = Callable[[str, Any], None]


def certificate_values(*, receipt: Mapping[str, Any], receipt_hash: str, certificate: Mapping[str, Any] | None = None,
                       certificate_hash: str | None = None, witness: Mapping[str, Any] | None = None, state: str | None = None,
                       exception_mark: Sequence[str] | None = None, certificate_url: str | None = None,
                       emitted_count: int | None = None, custody: Mapping[str, Any] | None = None,
                       held: Sequence[Mapping[str, str]] | None = None) -> Values:
    """The values as a flat mapping, only those known. `receipt` is the statement D; `certificate`
    is rho as a mapping (once submitted); `witness` the statement W (once sealed); `state` the
    archive's submission state; `exception_mark` the archive's own recomputation, never the
    recorder's; `emitted_count` the Q records the author-callable command emitted; `custody` a
    secure facility's signed statement and `held` the held files the deposit declares (paper 3.5)."""
    values: Values = {}

    def put(name: str, value: Any) -> None:
        if value is None or value == "":
            return
        values[name] = value if isinstance(value, list) else str(value)

    context = receipt.get("protocol_context") or {}
    put("certificateHash", certificate_hash)
    put("certificateURL", certificate_url)
    put("certificateTreeHash", receipt.get("package_hash"))
    put("certificateReceiptHash", receipt_hash)
    put("certificateArchive", receipt.get("archive"))
    put("certificateKeyId", context.get("key_id"))
    put("certificateReceiptLine", receipt.get("ledger_position"))
    put("certificateProtocolVersion", context.get("version"))
    put("certificateSchemaHash", context.get("schema"))
    if certificate is not None:
        tier = (certificate.get("closure") or {}).get("tier")
        if tier in TIER_VOCABULARY:
            put("certificateTier", tier)
        marks = list(exception_mark) if exception_mark is not None else list(certificate.get("exception_mark") or [])
        put("certificateExceptionMark", [m for m in marks if m in EXCEPTION_VOCABULARY] or ["none"])
        _put_sensitivity(put, certificate.get("sensitivity_summary") or {})
        _put_counts(put, certificate, emitted_count)
    if witness is not None:
        put("certificateWitnessLine", witness.get("ledger_position"))
    put("certificateState", state)
    custodian, until = custodian_values(custody, held or [])
    put("certificateCustodian", custodian)
    put("certificateCustodyUntil", until)
    return values


def custodian_values(custody: Mapping[str, Any] | None, held: Sequence[Mapping[str, str]]) -> tuple[str | None, str | None]:
    """The custodian of the held files and the date until which a facility keeps them (paper 3.5,
    S3.5: "the metadata field names their custodian"; the facility's statement names the date).
    The custodian is the facility's name from its statement, or "author" for licensed data; the
    held data's sources and versions follow, since the paper has the metadata name them."""
    if not held and custody is None:
        return None, None
    statement = (custody or {}).get("statement") or {}
    name = ((statement.get("custodian") or {}).get("name")) or (held[0].get("custodian") if held else None) or "author"
    holds = ", ".join(f"{h.get('source', '')}@{h.get('version', '')}" for h in held if h.get("source"))
    custodian = f"{name} (holds: {holds})" if holds else name
    until = statement.get("retention_until")
    until_text = datetime.fromtimestamp(int(until), timezone.utc).strftime("%Y-%m-%d") if isinstance(until, int) else None
    return custodian, until_text


def _put_sensitivity(put: Put, summary: Mapping[str, Any]) -> None:
    """The two-seed diagnostic's state, coverage counts and largest movement (paper 2.2 and Appendix B)."""
    if not summary:
        return
    state = str(summary.get("state") or "")
    reason = summary.get("reason")
    put("certificateSensitivityState", f"{state} ({reason})" if reason else state)
    put("certificateSensitivityCoverage",
        f"{summary.get('paired_coefficients', 0)} paired coefficient(s) from {summary.get('baseline_records', 0)} baseline and "
        f"{summary.get('comparison_records', 0)} certified-run estimate(s); {summary.get('unpaired_records', 0)} unpaired, "
        f"{summary.get('ambiguous_records', 0)} ambiguous, {summary.get('invalid_coefficients', 0)} invalid; "
        f"{summary.get('standardized_coefficients', 0)} with a standard-error scale")
    movement = summary.get("max_movement_in_baseline_se")
    put("certificateSensitivityMovement", _decimal(movement) if movement is not None else "not available")


def _put_counts(put: Put, certificate: Mapping[str, Any], emitted_count: int | None) -> None:
    """The counts the field records beside the tier (paper Appendix B): records in Q, records the
    author-callable command emitted, records excluded from the summary as repeated identities,
    compiled artifacts matching no registry digest, re-execution coverage n_c/n, oversize outputs,
    and the spot-check's counts when anything was declared for one (paper S3.2)."""
    put("certificateEstimateCount", (certificate.get("estimates") or {}).get("count"))
    put("certificateEmittedCount", emitted_count)
    put("certificateLoopCount", (certificate.get("sensitivity_summary") or {}).get("ambiguous_records"))
    artifacts = (certificate.get("dependency_audit") or {}).get("artifacts") or []
    put("certificateArtifactCount", sum(1 for a in artifacts if isinstance(a, list) and len(a) == 2 and a[1] is None))
    coverage = certificate.get("reexecution_coverage")
    if isinstance(coverage, list) and len(coverage) == 2:
        put("certificateCoverage", f"{coverage[0]}/{coverage[1]}")
    put("certificateOversizeCount", len(certificate.get("oversize") or []))
    spot = certificate.get("spot_check")
    if spot is not None:
        put("certificateSpotCheck", summary(spot))


def _decimal(hexfloat: Any) -> str:
    try:
        number = parse_number(hexfloat)
    except (ValueError, TypeError):
        return str(hexfloat)
    return "not available" if number is None else f"{number:.4g}"


def publication_document(values: Values, *, dataset_pid: str, version: str) -> dict[str, Any]:
    """The publication line's document: the field's contents as at publication, the mutable
    state excluded (paper Appendix B, "Ledger, proofs, and snapshots")."""
    return {"dataset": dataset_pid, "version": version, "field": {k: v for k, v in values.items() if k not in MUTABLE_FIELDS}}
