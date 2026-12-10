"""Finding 2: the run's step list is intact and every step saw the seed (paper 4.1).

R_T recomputed; every manifest reproduces its root; M_0 is the deposit plus the declared
dependencies; write-sets equal manifest differences; no runtime-cache path; every step finished;
every target ran in the deposited order; every transcript carries exactly one seed banner naming
the right seed; re-execution coverage recomputes; the spot-check record names the samples drawn
from s and its counts recompute (paper S3.2).
"""

from __future__ import annotations

from .. import constants
from ..audit import targets_of
from ..bundle import Bundle, CertificateView, Profile, StepView
from ..classify import is_runtime_cache
from ..coverage import replayable_steps
from ..scratch import manifest_difference
from ..declarations import DeclarationError, declared_dependencies, held_paths
from ..hashing import file_digest, salt_of, transcript_digest
from ..merkle import manifest_root, trace_root
from ..packed import PackedListError, with_entries
from ..report import Finding
from ..seeds import reseed_from_record
from ..spellings import Spellings
from .context import SALT_NOT_IN_HAND, Context, bytes_available, salt_missing, short
from .spot import check_spot_record

Manifest = dict[str, str]


def check_trace(bundle: Bundle, ctx: Context) -> Finding:
    finding = Finding(2)
    cert = bundle.certificate
    steps = cert.steps
    manifests = bundle.manifests
    _check_trace_root(finding, cert, steps)
    complete = _check_manifest_roots(finding, bundle, steps, manifests)
    if manifests:
        _check_first_manifest(finding, bundle, manifests[0])
    else:
        finding.unevaluated("2.3", FIRST_TITLE, bundle.withheld("the first manifest") or "the first manifest is not in hand")
    if complete:
        _check_write_sets(finding, steps, manifests)
        _check_cache_paths(finding, steps, manifests)
    _check_packed_folders_untouched(finding, steps)
    _check_step_order_and_completion(finding, steps)
    _check_targets(finding, bundle, cert, ctx, steps)
    _check_transcripts(finding, bundle, cert, ctx, steps)
    if complete:
        _check_coverage(finding, bundle, ctx, cert, manifests[:-1])
    check_spot_record(finding, bundle, ctx)
    return finding


def _check_trace_root(finding: Finding, cert: CertificateView, steps: list[StepView]) -> None:
    r_t = trace_root([s.record for s in steps])
    finding.check(r_t == cert.trace_root, "2.1", "The Merkle root of the step records recomputes",
                  f"R_T = {short(r_t)} over {len(steps)} records", f"recomputed {short(r_t)}, certificate says {short(cert.trace_root)}")


def _check_manifest_roots(finding: Finding, bundle: Bundle, steps: list[StepView], manifests: list[Manifest]) -> bool:
    """Part 2.2. Returns whether the bundle holds the n + 1 manifests a run leaves."""
    cert = bundle.certificate
    title = "Every stored manifest reproduces its recorded root"
    n = len(steps)
    if len(manifests) != n + 1:
        reason = bundle.withheld("the manifests") if not manifests else None
        if reason:
            finding.unevaluated("2.2", title, reason)
        else:
            finding.failed("2.2", title, f"{len(manifests)} manifests in hand for {n} steps; the run leaves n + 1 = {n + 1} (a missing piece, not a mismatch)")
        return False
    bad = [i for i, s in enumerate(steps) if manifest_root(manifests[i]) != s.pre_state_root]
    final_ok = cert.final_manifest_root is None or manifest_root(manifests[n]) == cert.final_manifest_root
    finding.check(not bad and final_ok, "2.2", title,
                  f"M_0 … M_{n}" + ("" if cert.final_manifest_root is not None
                                     else " (the certificate carries no final root to compare; the last manifest checked through the outputs)"),
                  f"pre-state roots differ at step(s) {bad}" if bad else "the final manifest does not reproduce the certificate's final root")
    return True


FIRST_TITLE = "The first manifest is exactly the deposited files plus the declared dependencies"


def _check_first_manifest(finding: Finding, bundle: Bundle, m0: Manifest) -> None:
    title = FIRST_TITLE
    if bundle.package_files is None:
        finding.unevaluated("2.3", title, "no separately deposited P* is in hand; the deposit was itself rebuilt from the first manifest")
        return
    try:
        salt = salt_of(bundle.package_files)                  # a restricted deposit's manifests carry hiding commitments (paper S9)
        entries = with_entries(bundle.package_files)          # a packed folder is one entry, as the run's manifest listed it (paper S2.1)
        expected = {p: file_digest(p, b, salt) for p, b in entries.items()}
        expected.update(declared_dependencies(bundle.package_files))
    except (DeclarationError, PackedListError) as exc:
        finding.failed("2.3", title, str(exc))
        return
    extra = sorted(set(m0) - set(expected))
    missing = sorted(set(expected) - set(m0))
    changed = sorted(p for p in set(expected) & set(m0) if expected[p] != m0[p])
    finding.check(not extra and not missing and not changed, "2.3", title, f"{len(expected)} entries",
                  f"extra: {extra[:5]}; missing: {missing[:5]}; different: {changed[:5]}")


def _check_write_sets(finding: Finding, steps: list[StepView], manifests: list[Manifest]) -> None:
    mismatched = [i for i, s in enumerate(steps) if manifest_difference(manifests[i], manifests[i + 1]) != s.written_files]
    finding.check(not mismatched, "2.4", "Each step's written-file list equals the difference of its two manifests",
                  "", f"step(s) {mismatched} record a write-set that differs from the manifests")


def _check_packed_folders_untouched(finding: Finding, steps: list[StepView]) -> None:
    """2.10: a packed folder is unchanged since deposit at every step (paper S2.1): no write-set names one."""
    touched = sorted({p for s in steps for p in s.written_files if p.endswith("/")})
    finding.check(not touched, "2.10", "No step's write-set names a packed folder", "",
                  f"the run created, changed or deleted something under a packed folder: {touched[:5]}")


def _check_cache_paths(finding: Finding, steps: list[StepView], manifests: list[Manifest]) -> None:
    cached = sorted({p for m in manifests for p in m if is_runtime_cache(p)} | {p for s in steps for p in s.written_files if is_runtime_cache(p)})
    finding.check(not cached, "2.5", "No manifest or write-set names a runtime-cache path", "", f"cache paths recorded: {cached[:5]}")


def _check_step_order_and_completion(finding: Finding, steps: list[StepView]) -> None:
    """Part 2.6: the per-language success test (capture/loading-line.md): exit status 0 for R and
    Python; for Stata, whose batch mode exits 0 even on error, the recorder's own completion flag."""
    n = len(steps)
    in_order = [s.index for s in steps] == list(range(n))
    incomplete = [s.index for s in steps if not s.completed or (s.language != "stata" and s.exit_code != 0)]
    finding.check(in_order and not incomplete and n > 0, "2.6", "Every step is numbered in order and completed",
                  f"{n} steps", ("no steps recorded" if n == 0 else "steps out of order" if not in_order
                                 else f"step(s) {incomplete} did not complete"))


def _check_targets(finding: Finding, bundle: Bundle, cert: CertificateView, ctx: Context, steps: list[StepView]) -> None:
    title = "Every target appears in the trace in the order of the deposited target list"
    files = ctx.package_files
    if files is None:
        reason = bundle.withheld("the deposited files")
        if reason:
            finding.unevaluated("2.7", title, reason)
        else:
            finding.failed("2.7", title, f"the deposited files are not in hand, so {constants.TARGET_ORDER_PATH} cannot be read")
        return
    if constants.TARGET_ORDER_PATH not in files:
        finding.failed("2.7", title, f"the deposited files carry no {constants.TARGET_ORDER_PATH}")
        return
    targets = targets_of(files)
    scripts = [s.script for s in steps]
    finding.check(scripts == targets and cert.targets == targets, "2.7", title, f"{len(targets)} targets",
                  f"trace runs {scripts}, target file says {targets}, certificate says {cert.targets}")


# ---- the transcripts and the seed banner -----------------------------------------------------------------

TRANSCRIPT_TITLE = "Every transcript hashes as recorded and carries exactly one seed banner naming the right seed"


def _check_transcripts(finding: Finding, bundle: Bundle, cert: CertificateView, ctx: Context, steps: list[StepView]) -> None:
    if not bundle.transcripts and steps:
        reason = bundle.withheld("the transcripts")
        if reason:
            finding.unevaluated("2.8", TRANSCRIPT_TITLE, reason)
            return
    if salt_missing(ctx):
        finding.unevaluated("2.8", TRANSCRIPT_TITLE, SALT_NOT_IN_HAND)
        return
    problems: list[str] = []
    reseeds_checked = 0
    for step in steps:
        transcript = bundle.transcripts.get(step.index)
        if transcript is None:
            problems.append(f"step {step.index}: transcript not in the bundle")
        elif transcript_digest(step.index, transcript, ctx.salt) != step.transcript_hash:
            problems.append(f"step {step.index}: the transcript does not hash to the recorded H(L_i)")
        else:
            step_problems, checked = _transcript_problems(bundle.profile, cert.seed, step, transcript, ctx.spellings)
            problems.extend(step_problems)
            reseeds_checked += checked
    detail_ok = "exactly one banner per step naming " + bundle.profile.banner_seed_description()
    if reseeds_checked:
        detail_ok += f"; {reseeds_checked} re-mapped reseed line(s) cohere with derive(s, k)"
    finding.check(not problems, "2.8", TRANSCRIPT_TITLE, detail_ok, "; ".join(problems[:6]))


def _transcript_problems(profile: Profile, run_seed: int, step: StepView, transcript: bytes, spellings: Spellings) -> tuple[list[str], int]:
    """The banner rule and the reseed-line arithmetic for one transcript. Returns the problems
    and the number of reseed lines whose arithmetic was checked."""
    problems: list[str] = []
    # A byte that is not UTF-8 is replaced, not refused: a program may print any bytes, and only
    # the banner and the reseed lines, which are ASCII, are read.
    lines = [line.rstrip("\r") for line in transcript.decode("utf-8", errors="replace").split("\n")]
    banner = profile.expected_banner(run_seed, step.index)
    count = sum(1 for line in lines if line == banner)
    if count != 1:
        problems.append(f"step {step.index}: {count} banner line(s) naming seed {profile.banner_seed(run_seed, step.index)}, expected exactly one")
    checked = 0
    for line in lines:
        match = profile.match_reseed_line(line)
        if match is None:
            continue
        printed, seated = match.group("k"), int(match.group("seed"))
        expected = reseed_from_record(run_seed, printed, spellings)
        if expected != seated:
            problems.append(f"step {step.index}: reseed line for k={printed} names seed {seated}, derive(s, k) is {expected}")
        checked += 1
    return problems, checked


# ---- re-execution coverage -------------------------------------------------------------------------------

def _check_coverage(finding: Finding, bundle: Bundle, ctx: Context, cert: CertificateView, pre_states: list[Manifest]) -> None:
    title = "Re-execution coverage recomputes as (n_c, n)"
    n = len(pre_states)
    try:
        held = held_paths(ctx.package_files) if ctx.package_files is not None else set()
    except DeclarationError:
        held = set()
    n_c = replayable_steps(pre_states, [s.script for s in cert.steps], lambda p, h: bytes_available(bundle, ctx, p, h), held, ctx.audit, ctx.spellings)
    if cert.coverage.pair is None:
        finding.unevaluated("2.9", title, f"recomputed ({n_c}, {n}); " + (cert.coverage.note or "the certificate records no comparable pair"))
        return
    finding.check((n_c, n) == cert.coverage.pair, "2.9", title, f"({n_c}, {n})",
                  f"recomputed ({n_c}, {n}), certificate says {cert.coverage.pair}")
