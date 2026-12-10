"""What the service remembers about each deposit and each submission, and the five states of a
submission (paper Appendix B, "After the certified run").

Records are plain JSON documents; the signed objects inside them are stored again, content-
addressed, on the ledger. A deposit record is keyed by its receipt's ledger document hash
H(enc({statement, signature})); a submission record by the certificate's hash H(enc(rho)).
"""

from __future__ import annotations

from typing import Any

SUBMITTED = "submitted"      # received; the gate passed what it could, D's proof not yet confirmed
REFUSED = "refused"          # the gate failed a finding, named in the record
SEALED = "sealed"            # W signed, pi pending
CONFIRMED = "confirmed"      # pi confirmed and the ledger proofs attached and checked
FAILED = "failed"            # the later pass found a proof or a ledger proof failing
STATES = (SUBMITTED, REFUSED, SEALED, CONFIRMED, FAILED)

PROOF_NONE = "none"          # the timestamp service could not be reached at issue; the pass retries
PROOF_PENDING = "pending"
PROOF_CONFIRMED = "confirmed"

ATTESTATION_NONE = "none"            # no transaction of the archive's own yet (paper S3.1, the attestation deadline)
ATTESTATION_REQUESTED = "requested"  # the archive's attestor was asked at the deadline; the reference is the transaction's
ATTESTATION_OVERDUE = "overdue"      # the deadline passed and this archive has no attestor to ask; the operator is told


def deposit_record(*, receipt: dict[str, Any], receipt_hash: str, statement_hash: str, deposit_id: str, predecessor: str | None,
                   predecessor_known_here: bool, package_hash: str, closure_hash: str, uploader: str, identity_assurance: str,
                   tool_build: list[str], data_paths: list[str], pulse_block_time: int, pulse_tip_height: int,
                   ledger_position: int, arrival_unix: int, restricted: bool = False,
                   held: list[dict[str, str]] | None = None, supersedes_receipt_hash: str | None = None,
                   container_digest: str | None = None) -> dict[str, Any]:
    return {
        "receipt": receipt, "receipt_hash": receipt_hash, "statement_hash": statement_hash, "id": deposit_id,
        "restricted": restricted, "access_request": None,          # a restricted deposit (paper S3.5) and where a reader asks for access
        "held": list(held or []),                                   # the held files declared: path, custodian, source, version
        "container_digest": container_digest,                       # the image the capsule names, held in the image store (paper S2.1)
        "predecessor": predecessor, "predecessor_known_here": predecessor_known_here, "package_hash": package_hash,
        "closure_hash": closure_hash, "uploader": uploader, "identity_assurance": identity_assurance, "tool_build": list(tool_build),
        "data_paths": list(data_paths), "pulse_block_time": pulse_block_time, "pulse_tip_height": pulse_tip_height,
        "ledger_position": ledger_position, "arrival_unix": arrival_unix, "authorized": [],
        "proof": {"status": PROOF_NONE, "height": None, "confirmed_time": None},
        "attestation": {"status": ATTESTATION_NONE, "reference": None, "unix": None},
        "superseded_by": None, "superseded_cause": None,            # set on a receipt reissued for cause (paper S3.1)
        "supersedes_receipt_hash": supersedes_receipt_hash,         # on the replacement: the dead receipt, kept beside it
        "certificate_hash": None, "durable": False,
    }


def submission_record(*, certificate_hash: str, receipt_hash: str, submitter: str, manifests_hash: str,
                      transcripts: dict[str, str], blobs: list[str], received_at: int) -> dict[str, Any]:
    return {
        "certificate_hash": certificate_hash, "receipt_hash": receipt_hash, "submitter": submitter,
        "manifests_hash": manifests_hash, "transcripts": transcripts, "blobs": list(blobs), "received_at": received_at,
        "state": SUBMITTED, "refusal": None, "failed_parts": [], "witness": None, "witness_hash": None,
        "ledger_position": None, "exception_mark": None, "sealed_at": None,
        "custody": None, "public_estimates_hash": None,             # a facility's statement; a restricted deposit's published Q
        "seed_sensitivity_hash": None,                                # a restricted deposit's per-estimate rows, kept with the evidence
        "proof": {"status": PROOF_NONE, "height": None, "confirmed_time": None}, "gate": None, "later_pass": None,
    }


def mark_proof(record: dict[str, Any], status: str, height: int | None = None, confirmed_time: int | None = None) -> None:
    record["proof"] = {"status": status, "height": height, "confirmed_time": confirmed_time}


def proof_confirmed(record: dict[str, Any]) -> bool:
    return record["proof"]["status"] == PROOF_CONFIRMED
