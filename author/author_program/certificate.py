"""rho from the closed dataset, the receipt and the certified run (paper 3.3.1 and Figure 3;
schema-v1/fields/certificate.json), validated by the rule book and encoded with enc."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from rulebook import constants
from rulebook.audit import audit
from rulebook.classify import inventory
from rulebook.coverage import replayable_steps
from rulebook.packed import with_entries
from rulebook.declarations import held_paths
from rulebook.enc import enc
from rulebook.hashing import commitment_hash, file_digest, group_hash_from_digests, salt_of
from rulebook.marks import UNHOOKED_PROCESS, exception_marks_in_order, marks_from_tier_and_reseeds, unhooked_interpreters
from rulebook.merkle import manifest_root, trace_root
from rulebook.normalization import normalize
from rulebook.objects import Certificate

from .closing import Closed
from .qcapture import capture_of
from .sensitivity import diagnostic
from .steps import RunOutcome


class CertificateError(Exception):
    """A run or a receipt from which no certificate can be written."""


def certificate(closed: Closed, receipt_statement: Mapping[str, Any], run: RunOutcome) -> bytes:
    """enc(rho) for the certified run under the receipt's seed."""
    if not run.completed:
        raise CertificateError(f"the certified run did not complete: {run.failure}")
    if tuple(receipt_statement["group_hashes"]) != tuple(closed.group_hashes):
        raise CertificateError("the receipt's group hashes are not the closed copy's; the deposit was a different tree")
    if receipt_statement["seed"] != run.seed:
        raise CertificateError("the run was not made under the receipt's seed")
    salt = salt_of(closed.files)                         # a restricted deposit: H(Q), the normalized hash and every stored hash salted (paper S9)
    capture = capture_of(run, salt)
    seed_sensitivity, summary = diagnostic(closed.baseline_records, capture.records, closed.s0, receipt_statement["seed"])
    outputs = run.outputs
    x = [*closed.group_hashes, group_hash_from_digests(outputs)]
    marks = marks_from_tier_and_reseeds(closed.tier, closed.reseeds)
    if unhooked_interpreters(run.steps, run.hook_records, run.seed):
        marks.add(UNHOOKED_PROCESS)                      # a launched interpreter the hook did not reach (paper S3.6)
    rho = {
        "protocol_version": constants.PROTOCOL_VERSION,
        "schema": constants.SCHEMA_HASH_PLACEHOLDER,
        "commitment": x,
        "commitment_hash": commitment_hash(x),
        "environment_capsule": closed.capsule,
        "capture_code": closed.capture_record,
        "final_manifest_root": manifest_root(run.manifests[-1]),
        "predecessor": receipt_statement["predecessor"],
        "source_state": closed.source_state,
        "closure": {"report_hash": closed.report_hash, "tier": closed.tier},
        "exception_mark": exception_marks_in_order(marks),
        "sensitivity_summary": summary,
        "seed_sensitivity": summary if salt is not None else seed_sensitivity,   # restricted: the rows stay with the evidence (paper S3.5)
        "deposit_receipt": dict(receipt_statement),
        "nonce": receipt_statement["nonce"],
        "seed": receipt_statement["seed"],
        "targets": list(closed.targets),
        "timeouts_ms": dict(closed.timeouts_ms),
        "trace": {"n": len(run.steps), "root": trace_root(run.steps), "steps": run.steps},
        "outputs": {"normalized_hash": _normalized_hash(run, salt), "files": outputs, "inventory": inventory(outputs)},
        "estimates": {"count": capture.count, "hash": capture.hash},
        "dependency_audit": {"external": closed.external, "reached": closed.reached, "undeclared": 0,
                             "artifacts": closed.artifacts, "reseeds": closed.reseeds},
        "reexecution_coverage": reexecution_coverage(closed, run),
        "oversize": sorted(run.oversize),
        "hook_records_hash": run.hook_records_hash,
        "spot_check": run.spot_check,
    }
    Certificate.from_mapping(rho)
    return enc(rho)


def sensitivity_rows(closed: Closed, receipt_statement: Mapping[str, Any], run: RunOutcome) -> bytes | None:
    """The seed sensitivity with its per-estimate rows, for the evidence set of a restricted
    deposit (paper S3.5; constants.SEED_SENSITIVITY_FILE); None for an ordinary deposit, whose
    certificate carries the rows itself."""
    salt = salt_of(closed.files)
    if salt is None:
        return None
    full, _ = diagnostic(closed.baseline_records, capture_of(run, salt).records, closed.s0, receipt_statement["seed"])
    return enc(full)


def _normalized_hash(run: RunOutcome, salt: bytes | None) -> str:
    """h_o after normalization, over the outputs stored as blobs (paper 2.1)."""
    return group_hash_from_digests({p: file_digest(p, normalize(p, run.blobs[h]), salt) for p, h in run.outputs.items() if h in run.blobs})


def reexecution_coverage(closed: Closed, run: RunOutcome) -> list[int]:
    """(n_c, n): the steps whose whole pre-state is in hand as bytes, as a stored blob or as a
    file unchanged since deposit (paper 3.2); a held file counts against a step only when that
    step reads it (rulebook.coverage, the checker's rule too)."""
    salt = salt_of(closed.files)
    # the deposited files as the hashing rules see them: a packed folder is one entry (paper S2.1), rebuilt from P* by the checker too
    deposited = {p: file_digest(p, b, salt) for p, b in {**with_entries(closed.files), **closed.fetched}.items()}
    in_hand = lambda path, digest: digest in run.blobs or deposited.get(path) == digest  # noqa: E731 -- the rule's callback
    held = held_paths(closed.files)
    complete = replayable_steps(run.manifests[:-1], [step["script"] for step in run.steps], in_hand, held, audit(closed.files) if held else None)
    return [complete, len(run.steps)]
