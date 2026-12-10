"""Finding 5: the tier, the audit, the process observations and the exception mark (paper 4.1).

The tier recomputed from the closure report; the dependency audit re-run on P* (no undeclared
reference; the certificate's reseed lines); the declared, recorded and reached dependencies
agree; process observations present; the exception mark recomputed from the tier and the re-run
audit's reseed lines.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from ..artifacts import digest_problems, manifest_problems, recorded_digests
from ..bundle import Bundle, CertificateView
from ..closure_report import problems_with_report, problems_with_shape, tier_of_report
from ..declarations import DeclarationError, declared_external, fetched_declarations
from ..hashing import hook_records_digest, sha256_hex
from ..registry import Lookup
from ..marks import (
    RECOMPUTED_MARKS,
    UNHOOKED_PROCESS,
    exception_marks_in_order,
    hook_records_from_bytes,
    marks_from_tier_and_reseeds,
    unhooked_interpreters,
)
from ..report import Finding
from .context import SALT_NOT_IN_HAND, Context, receipt_signs_report, salt_missing, short

REPORT_TITLE = "The closure report is in hand and the tier recomputes from it"
AUDIT_TITLE = "The dependency audit re-run on P* finds no undeclared reference and the certificate's reseed lines"
FETCH_TITLE = "The declared, recorded and reached dependencies agree"
ARTIFACTS_TITLE = "The artifact manifest lists the compiled files the audit cannot read, as recomputed from the deposit"
REGISTRY_TITLE = "Each recorded registry digest is the one the index publishes for that file"
IMAGE_TITLE = "The manifest covers the container image's compiled files"


def check_closure_audit_and_marks(bundle: Bundle, ctx: Context) -> Finding:
    finding = Finding(5)
    cert = bundle.certificate
    _check_closure_report(finding, bundle, ctx)
    finding.unevaluated("5.2", "The per-estimate seed sensitivity and its summary recompute",
                        "the schema names the diagnostic (continuous-seed-sensitivity-v1) but does not yet fix its arithmetic; deferred")
    _check_audit_rerun(finding, bundle, ctx)
    _check_declared_undeclared(finding, cert)
    _check_fetch_record(finding, bundle, ctx)
    _check_artifact_manifest(finding, bundle, ctx)
    _check_process_observations(finding, cert)
    _check_exception_mark(finding, bundle, ctx)
    _check_hooks(finding, bundle, ctx)
    return finding


# ---- the closure report and the tier -------------------------------------------------------------------

def _check_closure_report(finding: Finding, bundle: Bundle, ctx: Context) -> None:
    cert, receipt = bundle.certificate, bundle.receipt
    if bundle.closure_report is None:
        reason = bundle.withheld("the closure report")
        if reason:
            finding.unevaluated("5.1", REPORT_TITLE, reason)
        elif bundle.profile.closure_report_carried:
            finding.failed("5.1", REPORT_TITLE, "the closure report is absent, so the tier is unmeasured")
        else:
            finding.unevaluated("5.1", REPORT_TITLE, "bundles of this profile do not carry the closure report; the certificate names its hash "
                                + short(cert.closure.report_hash))
        return
    report_hash = sha256_hex(bundle.closure_report)
    problems: list[str] = []
    if cert.closure.report_hash is not None and report_hash != cert.closure.report_hash:
        problems.append(f"the report hashes to {short(report_hash)}, the certificate says {short(cert.closure.report_hash)}")
    if receipt.closure_hash is not None and not receipt_signs_report(receipt, bundle.closure_report):
        problems.append(f"the report hashes to {short(report_hash)}, the receipt signs {short(receipt.closure_hash)}")
    problems.extend(_tier_problems(bundle.closure_report, bundle, ctx))
    finding.check(not problems, "5.1", REPORT_TITLE, f"tier {ctx.tier}", "; ".join(problems[:4]))


def _tier_problems(report_bytes: bytes, bundle: Bundle, ctx: Context) -> list[str]:
    """The report read, checked against the receipt, and its tier recomputed into the context."""
    try:
        report = json.loads(report_bytes)
        shape = problems_with_shape(report)
        if shape:
            return shape
        problems = problems_with_report(report, bundle.receipt.package_hash)
        tier, unreadable = tier_of_report(report)
    except ValueError as exc:                     # not JSON, not UTF-8, or a gap that is not a captured number
        return [f"the closure report cannot be read: {exc}"]
    ctx.tier = tier
    ctx.closure_report = report
    problems.extend(unreadable)
    if tier != bundle.certificate.closure.tier:
        problems.append(f"the tier recomputed from the report is {tier}, the certificate says {bundle.certificate.closure.tier}")
    return problems


# ---- the audit re-run -----------------------------------------------------------------------------------

def _check_audit_rerun(finding: Finding, bundle: Bundle, ctx: Context) -> None:
    if ctx.package_files is None:
        finding.unevaluated("5.3", AUDIT_TITLE, "the deposited files are not in hand")
        return
    result = ctx.audit if ctx.audit is not None else bundle.profile.rerun_audit(ctx.package_files, ctx.spellings)
    if result is None:
        finding.unevaluated("5.3", AUDIT_TITLE, "the pattern set this profile's audit used is not published, so the audit cannot be re-run")
        return
    ctx.audit = result
    recorded = [list(line) for line in bundle.certificate.audit.reseeds]
    problems: list[str] = []
    if result.undeclared:
        problems.append(f"{len(result.undeclared)} reference(s) resolve outside the deposit: "
                        + ", ".join(f"{script} reads {reference!r}" for script, reference in result.undeclared[:3]))
    if result.reseeds != recorded:
        problems.append(f"the re-run lists {len(result.reseeds)} reseed line(s) {result.reseeds[:3]}, the certificate {len(recorded)} {recorded[:3]}")
    finding.check(not problems, "5.3", AUDIT_TITLE,
                  f"{len(result.reseeds)} reseed line(s), no undeclared reference (draft pattern set)", "; ".join(problems))


def _check_declared_undeclared(finding: Finding, cert: CertificateView) -> None:
    title = "The certificate reports no undeclared external reference"
    if cert.audit.undeclared is None:
        finding.unevaluated("5.4", title, "the certificate carries no count")
        return
    finding.check(cert.audit.undeclared == 0, "5.4", title, "", f"the certificate reports {cert.audit.undeclared}")


def _check_fetch_record(finding: Finding, bundle: Bundle, ctx: Context) -> None:
    """The declaration file, the certificate's external list and its fetch record name the same
    [locator, hash] pairs (paper 2.3; certificate.json dependency_audit)."""
    cert = bundle.certificate
    if ctx.package_files is None:
        finding.unevaluated("5.5", FETCH_TITLE, "the deposited files are not in hand")
        return
    try:
        declared = declared_external(ctx.package_files)
        fetched = sorted([d.locator, d.digest] for d in fetched_declarations(ctx.package_files))
    except DeclarationError as exc:
        finding.failed("5.5", FETCH_TITLE, str(exc))
        return
    external, reached = _locator_pairs(cert.audit.external), _locator_pairs(cert.audit.reached)
    # held files (paper S3.5) are declared but never fetched, so they appear in the external list and not among the reached
    finding.check(external == declared and reached == fetched, "5.5", FETCH_TITLE,
                  f"{len(declared)} declared" + (f", {len(declared) - len(fetched)} held" if len(fetched) != len(declared) else ""),
                  f"declared {declared[:3]}, certificate external {external[:3]}, fetched {fetched[:3]}, reached {reached[:3]}")


def _check_artifact_manifest(finding: Finding, bundle: Bundle, ctx: Context) -> None:
    """Part 5.9: the artifact manifest, the compiled files under the library root the audit cannot
    read, recomputed from P* in hand and compared with the certificate's (paper S2.3, S9). 5.9a:
    the registry digests it records, asked of the public indexes when the reader allows the
    network, unevaluated otherwise. 5.9b: the image's files are not covered yet."""
    cert = bundle.certificate
    if ctx.package_files is None:
        finding.unevaluated("5.9", ARTIFACTS_TITLE, "the deposited files are not in hand")
        return
    problems = manifest_problems(cert.audit.artifacts, ctx.package_files)
    digests = recorded_digests(cert.audit.artifacts)
    finding.check(not problems, "5.9", ARTIFACTS_TITLE, f"{len(cert.audit.artifacts)} compiled file(s) under the library root, {digests} with a registry digest",
                  "; ".join(problems))
    if ctx.registry is not None:
        _check_registry_digests(finding, cert.audit.artifacts, ctx)
    elif digests:
        finding.unevaluated("5.9a", REGISTRY_TITLE, "the registry is not consulted offline (--registry asks it)")
    if (cert.environment or {}).get("container_digest"):
        note = bundle.container_image
        served = f"; the archive serves it at {note['route']}" if note and note.get("route") else ""
        finding.unevaluated("5.9b", IMAGE_TITLE, "the image is not in hand" + served)


def _check_registry_digests(finding: Finding, recorded: list[Any], ctx: Context) -> None:
    """Part 5.9a with the registry asked: a recorded digest the index refutes fails (the index
    publishes that very file, and it holds other bytes at the path); one the index can no longer
    confirm leaves the part unevaluated (the indexes change); otherwise every recorded digest is
    confirmed. An entry recorded as matching none is never held against the certificate."""
    lookup = Lookup(ctx.registry, ctx.package_files)
    refuted, unconfirmed, would_match = digest_problems(recorded, ctx.package_files, lookup)
    confirmed = recorded_digests(recorded) - len(refuted) - len(unconfirmed)
    detail = f"{confirmed} recorded digest(s) confirmed by the index"
    if would_match:
        detail += f"; {would_match} entry(ies) recorded as matching none would match now"
    if refuted:
        finding.failed("5.9a", REGISTRY_TITLE, "; ".join(refuted))
    elif unconfirmed:
        finding.unevaluated("5.9a", REGISTRY_TITLE, f"{detail}; the index no longer publishes the recorded file for {len(unconfirmed)} entry(ies), "
                            f"{unconfirmed[:3]}" + ("; " + "; ".join(lookup.notes) if lookup.notes else ""))
    else:
        finding.passed("5.9a", REGISTRY_TITLE, detail)


def _locator_pairs(items: list[Any]) -> list[list[str]]:
    """Entries as sorted [locator, hash] pairs; an entry of another shape keeps its text and no hash."""
    pairs: list[list[str]] = []
    for item in items:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            pairs.append([str(item[0]), str(item[1])])
        elif isinstance(item, Mapping) and "locator" in item:
            pairs.append([str(item["locator"]), str(item.get("hash", ""))])
        else:
            pairs.append([str(item), ""])
    return sorted(pairs)


# ---- process observations and the exception mark -----------------------------------------------------------

def _check_process_observations(finding: Finding, cert: CertificateView) -> None:
    problems: list[str] = []
    for step in cert.steps:
        if not step.sampler or not isinstance(step.delta_ms, int):
            problems.append(f"step {step.index}: no sampler record")
        elif not step.processes:
            problems.append(f"step {step.index}: no process was observed")
    finding.check(not problems, "5.6", "Process observations are present for every step and labeled with their sampler",
                  "", "; ".join(problems[:5]))


def _check_exception_mark(finding: Finding, bundle: Bundle, ctx: Context) -> None:
    cert = bundle.certificate
    tier = ctx.tier or cert.closure.tier
    reseeds = ctx.audit.reseeds if ctx.audit is not None else cert.audit.reseeds
    held = marks_from_tier_and_reseeds(tier, reseeds)
    expected = exception_marks_in_order(m for m in held if m in bundle.profile.known_marks)
    # a mark the profile knows but a reader cannot yet recompute is left out of the comparison
    unrecomputed = [m for m in bundle.profile.known_marks if m not in RECOMPUTED_MARKS]
    recorded = [m for m in cert.exception_mark if m not in unrecomputed]
    detail = f"marks {expected or 'none'}" + ("" if ctx.tier else " (tier taken from the certificate; the report was not in hand)") \
        + ("" if ctx.audit is not None else " (reseed lines taken from the certificate; the audit was not re-run)")
    finding.check(recorded == expected, "5.7", "The exception mark equals the schema's function of tier and audit record",
                  detail, f"recomputed {expected}, certificate says {cert.exception_mark}")
    ctx.marks = expected


HOOKS_TITLE = "Every launched hooked interpreter has a hook record naming its step's seed"
OTHER_EXECUTABLES_TITLE = "Every other observed executable is exempt by the artifact manifest or a runtime root in the capsule"


def _check_hooks(finding: Finding, bundle: Bundle, ctx: Context) -> None:
    """Part 5.8: the hook records against the observed interpreters (the part of the unhooked-process
    mark a reader recomputes today); 5.8a names what still waits for the artifact manifest."""
    cert = bundle.certificate
    if cert.hook_records_hash is None:
        finding.unevaluated("5.8", HOOKS_TITLE, "the certificate names no hook-record file (written before 5 October 2026)")
        return
    data = bundle.hook_records
    if data is None:
        reason = bundle.withheld("the hook records")
        if reason:
            finding.unevaluated("5.8", HOOKS_TITLE, reason)
        else:
            finding.failed("5.8", HOOKS_TITLE, "the hook-record file is not in hand (a missing piece, not a mismatch)")
        return
    if salt_missing(ctx):
        finding.unevaluated("5.8", HOOKS_TITLE, SALT_NOT_IN_HAND)
        return
    digest = hook_records_digest(data, ctx.salt)
    if digest != cert.hook_records_hash:
        finding.failed("5.8", HOOKS_TITLE, f"the hook records in hand hash to {short(digest)}, the certificate says {short(cert.hook_records_hash)}")
        return
    records = hook_records_from_bytes(data)
    if records is None:
        finding.failed("5.8", HOOKS_TITLE, "a line of the hook-record file is not [pid, parent pid, seated seed]")
        return
    unhooked = unhooked_interpreters([s.record for s in cert.steps], records, cert.seed, ctx.spellings)
    marked = UNHOOKED_PROCESS in cert.exception_mark
    if unhooked:
        where = ", ".join(f"step {i} pid {pid}" for i, pid in unhooked[:5])
        finding.check(marked, "5.8", HOOKS_TITLE + ", or the certificate carries unhooked-process",
                      f"{len(unhooked)} unhooked interpreter(s) ({where}); the certificate carries the mark",
                      f"{len(unhooked)} interpreter(s) escaped the hook ({where}) and the certificate carries no unhooked-process mark")
        if ctx.marks is not None:
            ctx.marks = exception_marks_in_order([*ctx.marks, UNHOOKED_PROCESS])
    elif marked:
        finding.unevaluated("5.8", HOOKS_TITLE, f"{len(records)} hook record(s) cover every launched interpreter; the certificate's unhooked-process mark "
                            "may come from an executable this check cannot judge yet (5.8a)")
    else:
        finding.passed("5.8", HOOKS_TITLE, f"{len(records)} hook record(s)")
    finding.unevaluated("5.8a", OTHER_EXECUTABLES_TITLE, "the artifact manifest and the capsule's runtime roots are not built yet")
