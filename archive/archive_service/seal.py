"""Submission of the certificate, the gate, and the witness W (paper 3.3.1; Appendix B, "After
the certified run").

One certificate per receipt, from the depositor's account. Before signing, the archive runs
every finding it can evaluate: findings 1 through 6 over the deposited files and the submitted
certificate, with the checker's own finding functions, and finding 9 whole, which means
waiting until the receipt's proof has confirmed inside the coherence window. Any failure
refuses the submission, naming the finding. Then W is signed, its line appended, and the
certificate's hash submitted for its timestamp proof pi.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rulebook import constants
from rulebook.bundle import assemble
from rulebook.ceilings import Ceilings
from rulebook.coherence import window_problems
from rulebook.enc import enc
from rulebook.hashing import file_digest, hook_records_digest, salt_of, sha256, sha256_hex
from rulebook.objects import Certificate, CustodyStatement, SignedStatement, ToolBuild, ValidationError, Witness
from rulebook.pack import unpack
from rulebook.signatures import ArchiveKey
from rulebook.report import FAILED, Finding, Report
from rulebook.verify.closure import check_closure_audit_and_marks
from rulebook.verify.context import Context, learn_spellings
from rulebook.verify.estimates import check_estimates
from rulebook.verify.files import check_files
from rulebook.verify.outputs import check_outputs
from rulebook.verify.proof_parts import check_proof
from rulebook.verify.receipt import check_receipt
from rulebook.verify.trace import check_trace

from . import records
from .bundles import bundle_parts, write_submission_bundle
from .timestamps import TimestampUnavailable

if TYPE_CHECKING:
    from .service import Archive


class SubmissionRefused(Exception):
    """The submission is refused before the gate, with the cause in plain words."""


@dataclass
class SubmissionRequest:
    certificate: bytes                     # enc(rho), exactly
    manifests: list[dict[str, str]]
    transcripts: dict[int, bytes]
    blobs: dict[str, bytes]                # written files and capture files, by hash
    uploader_secret: str
    custody: dict[str, Any] | None = None  # a secure facility's signed statement {statement, signatures} (paper S3.5)
    public_estimates: bytes | None = None  # a restricted deposit's standalone or redacted Q, to publish beside rho
    seed_sensitivity: bytes | None = None  # a restricted deposit's per-estimate rows, kept with the restricted evidence


@dataclass
class SubmissionOutcome:
    record: dict[str, Any]

    @property
    def state(self) -> str:
        return self.record["state"]

    @property
    def witness(self) -> SignedStatement | None:
        return SignedStatement.from_mapping(self.record["witness"]) if self.record["witness"] else None


def submit(archive: "Archive", request: SubmissionRequest) -> SubmissionOutcome:
    account = archive.accounts.resolve(request.uploader_secret)
    if account is None:
        raise SubmissionRefused("the uploader secret is not one this archive knows")
    certificate = _canonical_certificate(request.certificate)
    certificate_hash = sha256_hex(request.certificate)
    deposit = _deposit_of(archive, certificate)
    _check_image(archive, certificate)
    if account.pseudonym != deposit["uploader"] and account.pseudonym not in deposit["authorized"]:
        raise SubmissionRefused("only the account that deposited the files, or one it authorized, may submit the certificate")
    earlier = deposit["certificate_hash"]
    if earlier is not None and earlier != certificate_hash:
        raise SubmissionRefused("a certificate was already submitted for this receipt; one certificate per receipt")
    if earlier == certificate_hash:
        return SubmissionOutcome(archive.submissions.get(certificate_hash))
    custody = _checked_custody(archive, certificate, certificate_hash, request.custody)
    submission = _store_submission(archive, request, certificate_hash, deposit, account.pseudonym, custody)
    return evaluate(archive, submission)


def _checked_custody(archive: "Archive", certificate: Certificate, certificate_hash: str,
                     custody: dict[str, Any] | None) -> dict[str, Any] | None:
    """The custodian statement a facility-held deposit needs (paper S3.5, S8): present, well
    formed, naming this certificate, signed by a custodian the key log recognizes now, and
    reporting no failed finding."""
    required = _facility_held(certificate)
    if custody is None:
        if required:
            raise SubmissionRefused("the certificate declares files a secure facility holds; its custodian statement is required")
        return None
    try:
        signed = SignedStatement.from_mapping(custody, "the custodian statement")
        statement = CustodyStatement.from_mapping(signed.statement)
    except ValidationError as exc:
        raise SubmissionRefused(f"the custodian statement does not have the fields the rules require: {exc}") from exc
    if statement.certificate_hash != certificate_hash:
        raise SubmissionRefused("the custodian statement names another certificate")
    keys = archive.custodian_keys_for(statement.key_id, archive.clock.now())
    if keys is None:
        raise SubmissionRefused(f"the custodian statement's key ({statement.key_id[:8]}…) is not a recognized custodian's")
    if not ArchiveKey.from_hex(*keys).verifies(signed.statement, signed.signatures):
        raise SubmissionRefused("the custodian statement's signature does not verify under the recognized custodian's key")
    if statement.failed_findings:
        raise SubmissionRefused(f"the custodian reports failed finding(s) {statement.failed_findings}")
    return signed.to_mapping()


def _check_image(archive: "Archive", certificate: Certificate) -> None:
    """Refusal (vi): the container image the certificate's capsule names is part of the evidence
    set (paper S2.1, S3.6), so the archive must hold it when the certificate is submitted."""
    digest = (certificate["environment_capsule"] or {}).get("container_digest")
    if digest and not archive.images.has(str(digest)):
        raise SubmissionRefused(f"(vi) the certificate's environment names the container image {digest}, which this archive does not hold")


def _facility_held(certificate: Certificate) -> bool:
    for locator, _digest in certificate["dependency_audit"]["external"]:
        if isinstance(locator, str) and locator.startswith(constants.HELD_LOCATOR_PREFIX):
            if locator[len(constants.HELD_LOCATOR_PREFIX):].partition("/")[0] != constants.AUTHOR_CUSTODIAN:
                return True
    return False


def evaluate(archive: "Archive", submission: dict[str, Any]) -> SubmissionOutcome:
    """Run the gate on a submission in the state `submitted` (or one refused at the key log's own
    parts, which the pass judges again); refuse, seal, or leave it waiting."""
    deposit = archive.deposits.get(submission["receipt_hash"])
    if deposit.get("superseded_by"):
        submission["state"] = records.REFUSED
        submission["failed_parts"] = []
        submission["refusal"] = _superseded_words(deposit)
        archive.submissions.put(submission["certificate_hash"], submission)
        return SubmissionOutcome(submission)
    archive.ensure_head_covering(deposit["ledger_position"])
    report, ctx = gate_report(archive, deposit, submission)
    submission["gate"] = report.to_dict()
    if report.failed:
        submission["state"] = records.REFUSED
        submission["failed_parts"] = _failed_parts(report)
        submission["refusal"] = "the gate failed: " + "; ".join(submission["failed_parts"])
        archive.submissions.put(submission["certificate_hash"], submission)
        return SubmissionOutcome(submission)
    if not records.proof_confirmed(deposit):
        submission["state"] = records.SUBMITTED
        archive.submissions.put(submission["certificate_hash"], submission)
        return SubmissionOutcome(submission)
    submission["exception_mark"] = list(ctx.marks or [])          # the archive's own recomputation, never the recorder's
    _seal(archive, deposit, submission)
    return SubmissionOutcome(submission)


# ---- the gate -----------------------------------------------------------------------------------------

def gate_report(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any]) -> tuple[Report, Context]:
    """Findings 1 to 6 with the checker's own functions, then the archive's own parts of findings
    6 and 9: the key's validity and the build's recognition at the receipt's confirmed time, the
    receipt's proof, and the coherence window."""
    bundle = assemble(bundle_parts(archive, deposit, submission), Path("<gate>"))
    ctx = Context()
    report = Report()
    report.notes.append(learn_spellings(bundle, ctx))                 # the certificate's own spellings (2026-10-21)
    report.findings = [
        check_files(bundle, ctx),
        check_trace(bundle, ctx),
        check_outputs(bundle, ctx),
        check_estimates(bundle, ctx),
        check_closure_audit_and_marks(bundle, ctx),
        check_receipt(bundle, ctx, archive.trust_anchors()),
        _archive_finding_9(archive, deposit),
    ]
    _archive_parts_of_finding_6(archive, deposit, report.finding(6))
    return report, ctx


def _archive_parts_of_finding_6(archive: "Archive", deposit: dict[str, Any], finding: Finding) -> None:
    """The archive knows its own key log, so it can judge what the offline checker leaves open."""
    if not records.proof_confirmed(deposit):
        return
    t_d = deposit["proof"]["confirmed_time"]
    key_id = deposit["receipt"]["statement"]["protocol_context"]["key_id"]
    finding.check(archive.keylog.entry_valid_at(key_id, t_d), "6.3a", "The signing key was valid at the receipt's confirmed time (archive's key log)",
                  f"key {key_id[:8]}… valid at {t_d}", f"key {key_id[:8]}… was not valid at {t_d}")
    tool = ToolBuild.from_pair(deposit["tool_build"])
    finding.check(archive.keylog.build_recognized(tool, t_d), "6.5a", "The build is recognized by the key log at the receipt's time (archive's key log)",
                  f"{tool.version}", f"build {tool.version} (source hash {tool.hash[:8]}…) not recognized by the key log at {t_d}, the receipt's confirmed time: "
                  "install the program the site serves now, then close, deposit, run and submit again (2026-10-21)")


def _archive_finding_9(archive: "Archive", deposit: dict[str, Any]) -> Finding:
    """Finding 9 as the archive can run it: the pulse it read itself, the receipt's proof it
    stored, and the window once that proof has confirmed."""
    finding = Finding(9)
    statement = deposit["receipt"]["statement"]
    pulse = statement["freshness_pulse"]
    finding.check(pulse["source"] == constants.PULSE_SOURCE and isinstance(pulse["height"], int), "9.1",
                  "The public random value names a Bitcoin block by height and hash", f"height {pulse['height']}", "malformed pulse")
    proof = archive.proofs.get(f"receipt-{deposit['receipt_hash']}.ots")
    if proof is not None:
        check_proof(finding, "9.3", "9.4", "The receipt's timestamp proof is for the signed receipt's exact bytes", proof,
                    sha256_hex(enc(statement)), "the signed receipt")
    if not records.proof_confirmed(deposit):
        finding.unevaluated("9.5", "The arrival time is sandwiched inside the coherence window", "the receipt's timestamp proof is still pending")
        return finding
    problems = window_problems(deposit["pulse_block_time"], deposit["arrival_unix"], deposit["proof"]["confirmed_time"])
    finding.check(not problems, "9.5", "The arrival time is sandwiched inside the coherence window",
                  f"pulse {deposit['pulse_block_time']}, arrival {deposit['arrival_unix']}, confirmed {deposit['proof']['confirmed_time']}",
                  "; ".join(problems))
    return finding


def _failed_parts(report: Report) -> list[str]:
    return [f"[{p.code}] {p.title}: {p.detail}" for f in report.findings for p in f.parts if p.state == FAILED]


# ---- storing and sealing ----------------------------------------------------------------------------------

def _canonical_certificate(data: bytes) -> Certificate:
    try:
        mapping = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SubmissionRefused(f"the certificate is not valid JSON: {exc}") from exc
    try:
        certificate = Certificate.from_mapping(mapping)
    except ValidationError as exc:
        raise SubmissionRefused(f"the certificate does not have the fields the rules require: {exc}") from exc
    if enc(mapping) != data:
        raise SubmissionRefused("the certificate bytes are not their canonical encoding; the witness signs enc(rho) exactly")
    return certificate


def _deposit_of(archive: "Archive", certificate: Certificate) -> dict[str, Any]:
    statement = certificate["deposit_receipt"]
    record = archive.find_deposit(statement["id"], statement["predecessor"])
    if record is not None and record["receipt"]["statement"] != statement and record.get("supersedes_receipt_hash"):
        dead = archive.deposits.get(record["supersedes_receipt_hash"])
        if dead is not None and dead["receipt"]["statement"] == statement:
            raise SubmissionRefused(_superseded_words(dead))
    if record is None or record["receipt"]["statement"] != statement or not record["durable"]:
        raise SubmissionRefused("the certificate cites a receipt this archive's ledger does not hold")
    return record


def _is_capture_file(path: str) -> bool:
    """A step's capture file (constants.CAPTURE_FILE_PATTERN), kept whole whatever its size."""
    prefix, suffix = constants.CAPTURE_FILE_PATTERN.split("{i}")
    return path.startswith(prefix) and path.endswith(suffix) and path[len(prefix):len(path) - len(suffix)].isdigit()


def _superseded_words(dead: dict[str, Any]) -> str:
    return (f"the receipt was reissued for cause ({dead.get('superseded_cause')}); the replacement is receipt "
            f"{dead['superseded_by']}: run the certified run again under its seed and submit that certificate")


def _store_submission(archive: "Archive", request: SubmissionRequest, certificate_hash: str, deposit: dict[str, Any],
                      submitter: str, custody: dict[str, Any] | None = None) -> dict[str, Any]:
    blobs = _checked_blob_names(archive, request, deposit)
    archive.blobs.put(request.certificate)
    manifests_hash = archive.blobs.put(json.dumps(request.manifests, sort_keys=True).encode("utf-8"))
    transcripts = {str(i): archive.blobs.put(data) for i, data in request.transcripts.items()}
    for name, data in blobs.items():
        archive.blobs.put_named(name, data)
    submission = records.submission_record(certificate_hash=certificate_hash, receipt_hash=deposit["receipt_hash"], submitter=submitter,
                                           manifests_hash=manifests_hash, transcripts=transcripts, blobs=sorted(blobs), received_at=archive.clock.now())
    submission["custody"] = custody
    if request.public_estimates is not None:
        submission["public_estimates_hash"] = archive.blobs.put(request.public_estimates)
    if request.seed_sensitivity is not None:
        submission["seed_sensitivity_hash"] = archive.blobs.put(request.seed_sensitivity)
    archive.submissions.put(certificate_hash, submission)
    deposit["certificate_hash"] = certificate_hash
    archive.deposits.put(deposit["receipt_hash"], deposit)
    return submission


def _checked_blob_names(archive: "Archive", request: SubmissionRequest, deposit: dict[str, Any]) -> dict[str, bytes]:
    """Each submitted blob under the name it is stored by: its plain hash, or, for a restricted
    deposit (paper S9), the hiding commitment of its bytes at a path some manifest records for that
    name; any other name is refused, since nothing could ever find or check the blob. A blob larger
    than the blob ceiling the deposit's receipt names is refused too (rulebook.ceilings; the
    archive's own since 8 December 2026), except a capture file, which is always kept."""
    salt = salt_of(unpack(archive.packages.read(deposit["package_hash"]))) if deposit.get("restricted") else None
    blob_ceiling = Ceilings.from_receipt(deposit["receipt"]["statement"]).blob_bytes
    paths_by_name: dict[str, set[str]] = {}
    for manifest in request.manifests:
        for path, digest in manifest.items():
            paths_by_name.setdefault(digest, set()).add(path)
    checked: dict[str, bytes] = {}
    for name, data in request.blobs.items():
        if len(data) > blob_ceiling and not all(_is_capture_file(path) for path in paths_by_name.get(name, ())):
            raise SubmissionRefused(f"the submitted blob {name[:8]}… is {len(data)} bytes, above the blob ceiling of {blob_ceiling} bytes the "
                                    "receipt names; a written file above it is kept by hash alone (run the certified run with the program "
                                    "the receipt's ceilings govern)")
        plain = sha256_hex(data)
        if name == plain or (salt is not None and any(file_digest(path, data, salt) == name for path in paths_by_name.get(name, ()))):
            checked[name] = data
        elif salt is not None and name == hook_records_digest(data, salt):       # the one blob no manifest lists: it lies outside the tree
            checked[name] = data
        else:
            raise SubmissionRefused(f"the submitted blob {name[:8]}… is named neither by its hash nor by its hiding commitment at a recorded path")
    return checked


def _seal(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any]) -> None:
    now = archive.clock.now()
    with archive.ledger.lock:
        position = archive.ledger.next_position()
        witness = Witness.build(H_enc_rho=submission["certificate_hash"], archive_identity=archive.identity(),
                                protocol_context=archive.protocol_context(), ledger_position=position,
                                submitter=submission["submitter"], signature_time=now)
        signed = archive.keys.sign(dict(witness.mapping))
        note = archive.worklog.begin("seal", {"certificate_hash": submission["certificate_hash"], "witness_hash": signed.document_hash()})
        submission.update({"witness": signed.to_mapping(), "witness_hash": signed.document_hash(), "ledger_position": position,
                           "state": records.SEALED, "sealed_at": now})
        archive.submissions.put(submission["certificate_hash"], submission)
        archive.ledger.append("W", signed, now)
        archive.worklog.finish(note)
        archive.ensure_head_covering(position)
    _submit_certificate_for_timestamp(archive, submission)
    write_submission_bundle(archive, deposit, submission)
    archive.submissions.put(submission["certificate_hash"], submission)        # with the fingerprint of the bundle just written


def _submit_certificate_for_timestamp(archive: "Archive", submission: dict[str, Any]) -> None:
    try:
        proof = archive.timestamps.stamp(sha256(archive.blobs.read(submission["certificate_hash"])))
    except TimestampUnavailable:
        return
    archive.proofs.put(f"certificate-{submission['certificate_hash']}.ots", proof)
    records.mark_proof(submission, records.PROOF_PENDING)
    archive.submissions.put(submission["certificate_hash"], submission)
