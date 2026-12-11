"""The reader's check: the ten findings of paper section 4.1, offline first.

Every finding recomputes values from the files in hand and compares them with the certificate;
nothing is read off the certificate and believed. A part that needs material the bundle does
not carry, or a live source, is reported as unevaluated with its reason, never as passed and
never as failed. Absence of the deposited files or of a piece of the evidence set is failure.

One module per finding; `context.py` carries what one finding learns and a later one uses.
"""

from __future__ import annotations

from ..bundle import Bundle
from ..report import Report
from ..signatures import ArchiveKey
from .chain import StoredChain
from .closure import check_closure_audit_and_marks
from .context import Context, learn_spellings
from .estimates import check_estimates
from .files import check_files
from .keys import TrustAnchors
from .ledger import ReferenceHead, check_ledger
from .outputs import check_outputs
from .receipt import check_receipt
from .timestamps import check_certificate_timestamp, check_dates
from .trace import check_trace
from .witness import check_witness
from ..registry import Registry
from ..reexecute import Checked, Plan, reexecute

__all__ = ["Plan", "ReferenceHead", "StoredChain", "TrustAnchors", "verify_bundle"]


def verify_bundle(bundle: Bundle, archive_key: ArchiveKey | None = None, reference_head: ReferenceHead | None = None, *,
                  root_key: ArchiveKey | None = None, reexecution: Plan | None = None, registry: Registry | None = None,
                  chain: StoredChain | None = None) -> Report:
    """Run the ten findings over a bundle under what the reader pinned: the archive's root key,
    which signs the key log the signing keys are then taken from, or the signing key itself; and,
    with a stored header chain, the block hash pinned beside the root, so findings 8, 9 and 10 read
    the blocks offline. With a re-execution plan (k > 0), Part 2 follows: k drawn steps re-run and
    judged (paper S4.2). With a registry, finding 5.9a asks the public package indexes about the
    recorded registry digests."""
    anchors = TrustAnchors(archive_key, root_key)
    report = Report()
    report.notes.append(f"layout: {bundle.profile.name}; version-1 findings applied")
    report.notes.append(f"pinned: {anchors.describe()}")
    if chain is not None:
        report.notes.extend(chain.notes())
    report.notes.extend(f"profile spelling: {note}" for note in bundle.profile.notes)
    report.notes.extend(bundle.notes)
    # The numbering orders the report, not the dependencies: finding 1 re-runs finding 5's audit
    # over P*, since its partition into data and other inputs consumes the audit's result, and
    # keeps it in the context for finding 5.
    ctx = Context(registry=registry)
    report.notes.append(learn_spellings(bundle, ctx))
    report.findings = [
        check_files(bundle, ctx),
        check_trace(bundle, ctx),
        check_outputs(bundle, ctx),
        check_estimates(bundle, ctx),
        check_closure_audit_and_marks(bundle, ctx),
        check_receipt(bundle, ctx, anchors),
        check_witness(bundle, anchors),
        check_certificate_timestamp(bundle, chain, anchors),
        check_dates(bundle, chain),
        check_ledger(bundle, anchors, reference_head, chain),
    ]
    if reexecution is not None and reexecution.k > 0:
        learned = Checked(tier=ctx.tier, salt=ctx.salt, restricted=ctx.restricted, package_files=ctx.package_files, audit=ctx.audit,
                          closure_report=ctx.closure_report, spellings=ctx.spellings)
        report.reexecution = reexecute(bundle, learned, reexecution)
    return report
