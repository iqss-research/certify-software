"""The layout of the certificates the earlier implementation made on 16-18 September 2026
(protocol "reproai-cert-v5"; the test fixtures):

    certificate.json           the certificate, written as its canonical encoding
    issuer_witness.json        the witness statement and signature, plus the ledger inclusion proofs
    ledger_head.json           the signed ledger head
    trace.json                 the step records and every manifest M_0 ... M_n
    logs/step<i>.stdout.txt    the transcripts
    blobs/<hash>               every deposited and written file, by hash
    deposit_receipt.ots, certificate.json.ots   timestamp proofs

Its field names are observed facts about the data, mapped here onto the model; where the
protocol's spelling differs from version 1, `LEGACY_V5_PROFILE` says so. The objects of this
layout are not validated field by field as version 1's are, so each value is read in the shape
the findings need, and anything else raises BundleError.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..hashing import is_hex64
from ..objects import LedgerEntry, ValidationError
from ..objects.validation import is_int
from ..signatures import Signatures
from ..seeds import is_valid_seed
from .common import (
    BundleError,
    encodable,
    hash_at,
    hex_list,
    inside,
    integer_at,
    list_at,
    load_json,
    manifest_from,
    object_at,
    parse_json,
    read_optional,
    text_at,
    texts,
    tool_build_of_capsule,
    value_at,
)
from .model import (
    LEGACY_V5_PROFILE,
    AuditView,
    Bundle,
    CertificateView,
    ClosureView,
    CoverageView,
    FolderBlobStore,
    HeadView,
    InclusionView,
    OutputsView,
    ReceiptView,
    StepView,
    WitnessView,
)

LEGACY_FILES = ("issuer_witness.json", "ledger_head.json", "trace.json")
_CERT = "certificate.json"


def read_legacy(folder: Path) -> Bundle:
    raw = read_optional(folder / _CERT)
    if raw is None:
        raise BundleError("the certificate is missing: certificate.json")
    cert = parse_json(raw, f"the certificate ({_CERT})")
    witness_file = load_json(folder / "issuer_witness.json", "the witness")
    head_file = load_json(folder / "ledger_head.json", "the ledger head")
    trace = load_json(folder / "trace.json", "the trace")
    head = _head_view(folder, head_file)
    steps = _step_views(trace)
    return Bundle(
        folder=folder,
        profile=LEGACY_V5_PROFILE,
        certificate=_certificate_view(cert, raw, steps),
        receipt=_receipt_view(cert),
        witness=_witness_view(witness_file),
        inclusions=_inclusions(witness_file, head),
        heads=[head],
        keylog_entries=[],
        access=None,
        custody=None,
        hook_records=None,
        public_estimates=None,
        public_estimates_salt=None,
        seed_sensitivity=None,
        receipt_proof=read_optional(folder / "deposit_receipt.ots"),
        certificate_proof=read_optional(folder / "certificate.json.ots"),
        manifests=_manifests(trace),
        transcripts=_transcripts(folder, cert),
        blobs=FolderBlobStore(folder / "blobs"),
        closure_report=None,
        package_files=None,
    )


# ---- the receipt: the signed `receipt` object inside the certificate ---------------------------------

def _receipt_view(cert: Any) -> ReceiptView:
    deposit = object_at(cert, "freshness", "issuer_authorization_binding", "deposit", what=_CERT)
    receipt = encodable(object_at(deposit, "receipt", what=_CERT), "the receipt")
    payload = deposit.get("receipt_payload")
    what = "the receipt"
    return ReceiptView(
        statement=receipt,
        signatures=Signatures(text_at(deposit, "receipt_enc_signature", what=_CERT)),
        id=text_at(receipt, "id", what=what),
        package_hash=hash_at(receipt, "package_hash", what=what),
        group_hashes=_group_hashes(receipt),
        arrival_unix=integer_at(receipt, "arrival_unix", what=what),
        uploader=text_at(receipt, "uploader", what=what),
        identity_assurance=text_at(receipt, "identity_assurance", what=what),
        predecessor=receipt.get("predecessor"),
        protocol_version=text_at(receipt, "protocol_context", "protocol_version", what=what),
        schema=None,
        key_id=text_at(receipt, "archive_key_hash", what=what),
        tool_build=_payload_tool(payload),
        ledger_position=integer_at(receipt, "ledger_position", what=what),
        freshness_pulse=_pulse(receipt),
        pulse_asserted_time=_asserted_block_time(payload),
        nonce=text_at(receipt, "nonce", what=what),
        seed=integer_at(receipt, "seed", what=what),
        closure_hash=None,
        supersedes=None,
    )


def _group_hashes(receipt: Mapping[str, Any]) -> tuple[str, str, str, str]:
    hashes = value_at(receipt, "group_hashes", what="the receipt")
    if not isinstance(hashes, list) or len(hashes) != 4 or not all(is_hex64(h) for h in hashes):
        raise BundleError("the receipt's group_hashes is not four 64-character hashes")
    return (hashes[0], hashes[1], hashes[2], hashes[3])


def _pulse(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """The pulse travels as the sixth member of the receipt's context: [source, height, hash]."""
    context = value_at(receipt, "context", what="the receipt")
    if not isinstance(context, list) or len(context) < 6 or not isinstance(context[5], list) or len(context[5]) != 3:
        raise BundleError("the receipt's context does not carry the public random value as its sixth member")
    source, height, block_hash = context[5]
    return {"source": source, "height": height, "block_hash": block_hash}


def _payload_tool(payload: Any) -> tuple[str, str] | None:
    """The tool build lives in the second signed receipt object, not in the receipt proper."""
    if isinstance(payload, Mapping) and isinstance(payload.get("client_version"), str) and is_hex64(payload.get("client_digest")):
        return (payload["client_version"], payload["client_digest"])
    return None


def _asserted_block_time(payload: Any) -> int | None:
    """The archive's own claim of the pulse block's time, when its second receipt object makes one."""
    if not isinstance(payload, Mapping) or not isinstance(payload.get("freshness_pulse"), Mapping):
        return None
    block_time = payload["freshness_pulse"].get("block_unix")
    if block_time is not None and not is_int(block_time):
        raise BundleError("the receipt payload's asserted block time is not a whole number")
    return block_time


# ---- the witness and the ledger -----------------------------------------------------------------------

def _witness_view(witness_file: Any) -> WitnessView:
    statement = encodable(object_at(witness_file, "certify_witness", what="issuer_witness.json"), "the witness")
    what = "the witness"
    return WitnessView(
        statement=statement,
        signatures=Signatures(text_at(witness_file, "witness_signature", what="issuer_witness.json")),
        H_enc_rho=text_at(statement, "certificate_sha256", what=what),
        protocol_version=text_at(statement, "protocol_context", "protocol_version", what=what),
        schema=None,
        key_id=text_at(statement, "issuer", "issuer_key_id", what=what),
        ledger_position=integer_at(statement, "ledger_position", what=what),
        submitter=None,
        signature_time=integer_at(statement, "witnessed_unix", what=what),
    )


def _head_view(folder: Path, head_file: Any) -> HeadView:
    statement = encodable(object_at(head_file, "head", what="ledger_head.json"), "the ledger head")
    what = "the ledger head"
    anchor = head_file.get("anchor")
    sidecar = anchor.get("sidecar") if isinstance(anchor, Mapping) else None
    return HeadView(
        statement=statement,
        signatures=Signatures(text_at(head_file, "signature", what="ledger_head.json")),
        size=integer_at(statement, "size", what=what),
        root=text_at(statement, "root", what=what),
        tree_hash=statement.get("tree_hash"),
        time=integer_at(statement, "time", what=what),
        key_id=text_at(statement, "archive_identity", "issuer_key_id", what=what),
        protocol_version=text_at(statement, "protocol_context", "protocol_version", what=what),
        proof=read_optional(inside(folder, sidecar, "the ledger head's anchor")) if sidecar is not None else None,
    )


def _inclusions(witness_file: Any, head: HeadView) -> dict[str, InclusionView]:
    inclusions: dict[str, InclusionView] = {}
    for kind, name in (("D", "deposit"), ("W", "witness")):
        proof = object_at(witness_file, "ledger_proofs", name, what="issuer_witness.json")
        what = f"the {name} inclusion proof"
        if proof.get("tree_size") != head.size:
            raise BundleError(f"{what} is for a tree of size {proof.get('tree_size')} but the head has size {head.size}")
        inclusions[kind] = InclusionView(kind, _entry(value_at(proof, "entry", what=what), what),
                                         hex_list(value_at(proof, "path", what=what), f"{what}'s path"), head)
    return inclusions


def _entry(raw: Any, what: str) -> list[Any]:
    try:
        return LedgerEntry.from_array(raw, f"{what}'s entry").to_array()
    except ValidationError as exc:
        raise BundleError(str(exc)) from exc


# ---- the run: manifests, step records, transcripts ---------------------------------------------------------

def _manifests(trace: Any) -> list[dict[str, str]]:
    manifests = value_at(trace, "manifests", what="trace.json")
    if not isinstance(manifests, list) or not manifests:
        raise BundleError("trace.json carries no manifests")
    return [manifest_from(m, f"manifest {i}") for i, m in enumerate(manifests)]


def _step_views(trace: Any) -> list[StepView]:
    return [_step_view(r) for r in list_at(trace, "step_records", what="trace.json")]


def _step_view(record: Any) -> StepView:
    what = "a step record"
    exit_code = integer_at(record, "exit_code", what=what)
    capture = record.get("process_capture") or {}
    if not isinstance(capture, Mapping):
        raise BundleError(f"{what}'s process_capture is not an object")
    processes = record.get("observed_processes") or []
    if not isinstance(processes, list):
        raise BundleError(f"{what}'s observed_processes is not a list")
    return StepView(
        index=integer_at(record, "index", what=what),
        script=text_at(record, "script", what=what),
        language=record.get("language"),
        completed=exit_code == 0,
        exit_code=exit_code,
        pre_state_root=hash_at(record, "pre_manifest_root", what=what),
        written_files=_written_files(value_at(record, "written_files", what=what)),
        transcript_hash=hash_at(record, "stdout_sha256", what=what),
        capture_file_hash=None,
        processes=list(processes),
        sampler=capture.get("backend"),
        delta_ms=capture.get("sampling_interval_ms"),
        record=encodable(record, what),
    )


def _written_files(items: Any) -> dict[str, tuple[str | None, str | None]]:
    """written_files is a list of [path, [before, after]], each hash 64 hex characters or null."""
    if not isinstance(items, list):
        raise BundleError("a step record's written_files is not a list")
    written: dict[str, tuple[str | None, str | None]] = {}
    for item in items:
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str) and isinstance(item[1], list)
                and len(item[1]) == 2 and all(h is None or is_hex64(h) for h in item[1])):
            raise BundleError("a step record's written_files entry is not [path, [before, after]]")
        written[item[0]] = (item[1][0], item[1][1])
    return written


def _transcripts(folder: Path, cert: Any) -> dict[int, bytes]:
    transcripts: dict[int, bytes] = {}
    for entry in list_at(cert, "execution_transcripts", what=_CERT):
        what = "an execution transcript entry"
        data = read_optional(inside(folder, value_at(entry, "file", what=what), what))
        if data is not None:
            transcripts[integer_at(entry, "step", what=what)] = data
    return transcripts


# ---- the certificate ------------------------------------------------------------------------------------

def _certificate_view(cert: Any, raw: bytes, steps: list[StepView]) -> CertificateView:
    environment = encodable(object_at(cert, "environment", what=_CERT), "the certificate's environment")
    outputs = object_at(cert, "outputs", what=_CERT)
    return CertificateView(
        mapping=cert, raw_bytes=raw,
        protocol_version=text_at(cert, "protocol_version", what=_CERT), schema=None,
        commitment=_commitment(cert), commitment_hash=text_at(cert, "commitment_hash", what=_CERT),
        final_manifest_root=None, predecessor=cert.get("supersedes_deposit_id"),
        environment=environment, capture_code=None,
        closure=ClosureView(text_at(cert, "closure_tier", what=_CERT), cert.get("closure_report_sha256")),
        exception_mark=_marks(cert.get("exception_mark")),
        seed=_seed(cert), nonce=text_at(cert, "freshness", "challenge_nonce", what=_CERT),
        targets=texts(value_at(cert, "targets", what=_CERT), "the certificate's targets"), steps=steps,
        trace_root=text_at(cert, "trace_merkle_root", what=_CERT),
        outputs=OutputsView(manifest_from(value_at(outputs, "files", what="the certificate's outputs"), "the certificate's output list"),
                            text_at(outputs, "normalized_hash", what="the certificate's outputs"),
                            _inventory(object_at(outputs, "inventory", what="the certificate's outputs"))),
        estimates=None,
        audit=_audit(cert.get("dependency_audit") or {}),
        coverage=_coverage(cert.get("cheap_replay")),
        oversize=_oversize(cert.get("oversized_blobs")),
        hook_records_hash=None,
        tool_build=tool_build_of_capsule(environment),
    )


def _seed(cert: Any) -> int:
    """The run seed, which the transcripts' reseed lines are recomputed from: 1..2^31-1."""
    seed = integer_at(cert, "seed", what=_CERT)
    if not is_valid_seed(seed):
        raise BundleError(f"the certificate's seed {seed} is outside 1..2^31-1")
    return seed


def _commitment(cert: Any) -> list[str]:
    x = value_at(cert, "commitment", what=_CERT)
    if not isinstance(x, list) or len(x) != 5 or not all(is_hex64(h) for h in x):
        raise BundleError("the certificate's commitment is not five 64-character hashes")
    return list(x)


def _inventory(inventory: Mapping[str, Any]) -> dict[str, int]:
    if not all(is_int(count) for count in inventory.values()):
        raise BundleError("the certificate's output inventory does not count whole files")
    return dict(inventory)


def _marks(mark: Any) -> list[str]:
    """exception_mark was null, one string, or a list."""
    if mark is None:
        return []
    if isinstance(mark, str):
        return [mark]
    return texts(mark, "the certificate's exception_mark (neither text, a list nor null)")


def _audit(audit: Any) -> AuditView:
    if not isinstance(audit, Mapping):
        raise BundleError("the certificate's dependency_audit is not an object")
    lists = {key: audit.get(key) or [] for key in ("unresolved_references", "unidentified_reads", "reseeds", "external_references")}
    if not all(isinstance(value, list) for value in lists.values()):
        raise BundleError("the certificate's dependency_audit carries a field that is not a list")
    return AuditView(undeclared=len(lists["unresolved_references"]) + len(lists["unidentified_reads"]), reseeds=list(lists["reseeds"]),
                     external=list(lists["external_references"]), reached=[])


def _coverage(cheap_replay: Any) -> CoverageView:
    note = None
    if isinstance(cheap_replay, Mapping):
        note = f"the certificate's cheap_replay = {dict(cheap_replay)} counts files, not steps, so it is not the paper's (n_c, n)"
    return CoverageView(None, note)


def _oversize(oversized: Any) -> list[str]:
    if isinstance(oversized, Mapping):
        return sorted(oversized.keys())
    return texts(oversized or [], "the certificate's oversized_blobs")
