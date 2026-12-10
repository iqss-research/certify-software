"""Finding 1: the deposited files match the certificate's fingerprints (paper 4.1).

h_c, h_d, h_u, h_e recomputed from P*, the data group being what the dependency audit re-run on
P* finds the scripts read (paper 2.1); h_x from x; the capture-code record coheres.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .. import constants
from ..bundle import Bundle, Profile, ReceiptView
from ..ceilings import Ceilings
from ..classify import Partition, is_code
from ..hashing import commitment_hash, file_digest, group_hash, group_hash_from_digests, salt_of
from ..pack import PackError, unpack
from ..packed import PackedListError, entry_count, packed_folders
from ..report import Finding
from .context import Context, learn_restriction, short

GROUP_TITLE = "The code, data and other-input group hashes recompute"
ENVIRONMENT_TITLE = "The environment hash recomputes"
CAPTURE_TITLE = "The capture-code record coheres and the capture code is the schema's"


def check_files(bundle: Bundle, ctx: Context) -> Finding:
    finding = Finding(1)
    files = package_in_hand(bundle, finding)
    ctx.package_files = files
    learn_restriction(bundle, ctx)
    if files is None:
        finding.unevaluated("1.2", GROUP_TITLE, "the deposited files are not all in hand")
        finding.unevaluated("1.4", ENVIRONMENT_TITLE, "the deposited files are not all in hand")
    else:
        _check_packed_folders_and_ceilings(finding, files, bundle.receipt)
        _check_group_hashes(finding, bundle, ctx, files)
    _check_commitment_hash(finding, bundle.certificate.commitment, bundle.certificate.commitment_hash)
    _check_capture_code_record(finding, bundle.certificate.capture_code, files)
    return finding


# ---- P* in hand -------------------------------------------------------------------------------------

def package_in_hand(bundle: Bundle, finding: Finding) -> dict[str, bytes] | None:
    """The closed replication dataset's files: from the packed file or folder given, else rebuilt
    from the first manifest and the stored blobs. Part 1.1; absence of a file is failure."""
    title = "Every deposited file is in hand and hashes to its recorded value"
    if bundle.package_files is not None:
        return bundle.package_files
    if not bundle.manifests:
        reason = bundle.withheld("the deposited files and the evidence set")
        if reason:
            finding.unevaluated("1.1", title, reason)
        else:
            finding.failed("1.1", title, "neither the packed deposit nor the evidence set's first manifest is in hand: a missing piece, not a mismatch")
        return None
    files: dict[str, bytes] = {}
    missing: list[str] = []
    wrong: list[str] = []
    salt = _salt_among_blobs(bundle, bundle.manifests[0])
    for path, digest in bundle.manifests[0].items():
        if not bundle.blobs.has(digest):
            missing.append(path)
            continue
        data = bundle.blobs.read(digest)
        if file_digest(path, data, salt) != digest:
            wrong.append(path)
        elif path.endswith("/"):                               # a packed folder (paper S2.1): the blob is pack(U), the files lie under the entry
            try:
                files.update({path + inner: content for inner, content in unpack(data).items()})
            except PackError:
                wrong.append(path)
        else:
            files[path] = data
    if missing or wrong:
        reason = bundle.withheld("the stored files") if missing and not wrong else None
        if reason:
            finding.unevaluated("1.1", title, reason)
            return None
        detail = []
        if missing:
            detail.append(f"{len(missing)} file(s) of the deposit are not in hand (a missing piece, not a mismatch): {', '.join(missing[:5])}")
        if wrong:
            detail.append(f"{len(wrong)} stored file(s) do not hash to their names: {', '.join(wrong[:5])}")
        finding.failed("1.1", title, "; ".join(detail))
        return None
    finding.passed("1.1", title, f"{len(files)} files rebuilt from the first manifest and the stored blobs")
    return files


def _salt_among_blobs(bundle: Bundle, m0: dict[str, str]) -> bytes | None:
    """A restricted deposit's salt file R, when the first manifest names it and its blob is stored:
    the one entry that vouches for itself, since its own hash is salted under it (paper S9)."""
    digest = m0.get(constants.SALT_FILE_PATH)
    if digest is None or not bundle.blobs.has(digest):
        return None
    candidate = bundle.blobs.read(digest)
    return candidate if file_digest(constants.SALT_FILE_PATH, candidate, candidate) == digest else None


# ---- the packed-folder list and the ceilings (paper S2.1 and S3.1, finding 1) ----------------------

LIST_TITLE = "The packed-folder list obeys the rules"
CEILING_TITLE = "P* has no more entries and is no larger than the ceilings the receipt names"


def _check_packed_folders_and_ceilings(finding: Finding, files: Mapping[str, bytes], receipt: ReceiptView) -> list[str]:
    """The ceilings are the archive's, named in the receipt since 8 December 2026 (rulebook.ceilings);
    a receipt from before the field is held to the former constants, which governed it."""
    try:
        folders = packed_folders(files)
    except PackedListError as exc:
        finding.failed("1.8", LIST_TITLE, str(exc))
        finding.unevaluated("1.9", CEILING_TITLE, "the packed-folder list is broken, so the entries cannot be counted")
        return []
    finding.passed("1.8", LIST_TITLE, f"{len(folders)} packed folder(s)" if folders else "no packed folder")
    ceilings = receipt.ceilings or Ceilings.former()
    source = "the receipt's ceilings" if receipt.ceilings is not None else "the former constants (a receipt from before the ceilings field)"
    entries, size = entry_count(files, folders), sum(len(b) for b in files.values())
    finding.check(entries <= ceilings.entries and size <= ceilings.size_bytes, "1.9", CEILING_TITLE,
                  f"{entries} entries, {size} bytes, within {source}",
                  f"{entries} entries (ceiling {ceilings.entries}), {size} bytes (ceiling {ceilings.size_bytes}), against {source}")
    return folders


# ---- the four group hashes -------------------------------------------------------------------------

def _check_group_hashes(finding: Finding, bundle: Bundle, ctx: Context, files: dict[str, bytes]) -> None:
    cert = bundle.certificate
    x = cert.commitment
    try:
        groups = bundle.profile.groups(files, _data_paths(bundle, ctx, files, x[1]))
    except PackedListError as exc:
        finding.failed("1.2", GROUP_TITLE, f"the packed-folder list is broken: {exc}")
        finding.unevaluated("1.4", ENVIRONMENT_TITLE, "the packed-folder list is broken")
        return
    salt = ctx.salt                                        # a restricted deposit: every per-file hash salted (paper S3.5)
    h_c = _check_code_hash(finding, groups.code, x[0], salt)
    h_d, h_u = _check_data_and_inputs_hashes(finding, groups, x[1], x[2], salt)
    h_e = _check_environment_hash(finding, bundle.profile, files, cert.environment, x[3], salt)
    if h_d is not None and h_u is not None and h_e is not None:
        ctx.recomputed_group_hashes = (h_c, h_d, h_u, h_e)


def _data_paths(bundle: Bundle, ctx: Context, files: dict[str, bytes], expected_d: str) -> list[str] | None:
    """The data group: the files the dependency audit finds the scripts read (paper 2.1). The audit
    is kept for finding 5. Where the profile's pattern set is not published, the certificate is
    split only when it commits to an empty data group."""
    ctx.audit = bundle.profile.rerun_audit(files, ctx.spellings)
    if ctx.audit is not None:
        return ctx.audit.data_paths
    if expected_d == group_hash_from_digests({}):
        return []
    return None


def _check_code_hash(finding: Finding, code: dict[str, bytes], expected: str, salt: bytes | None) -> str:
    h_c = group_hash(code, salt)
    finding.check(h_c == expected, "1.2", "The code group hash recomputes",
                  f"{len(code)} code files; h_c = {short(h_c)}",
                  f"recomputed {short(h_c)} over {len(code)} code files, certificate says {short(expected)}")
    return h_c


def _check_data_and_inputs_hashes(finding: Finding, groups: Partition, expected_d: str, expected_u: str,
                                  salt: bytes | None) -> tuple[str | None, str | None]:
    title = "The data and other-input group hashes recompute"
    if groups.data is None or groups.inputs is None:
        finding.unevaluated("1.3", title,
                            "the split between data and other inputs needs the pattern set this profile's audit used, which is not published")
        return None, None
    h_d, h_u = group_hash(groups.data, salt), group_hash(groups.inputs, salt)
    finding.check(h_d == expected_d and h_u == expected_u, "1.3", title,
                  f"{len(groups.data)} data files, {len(groups.inputs)} other inputs",
                  f"recomputed h_d {short(h_d)} / h_u {short(h_u)}, certificate says {short(expected_d)} / {short(expected_u)}")
    return h_d, h_u


def _check_environment_hash(finding: Finding, profile: Profile, files: Mapping[str, bytes],
                            capsule: Mapping[str, object], expected: str, salt: bytes | None) -> str | None:
    h_e = profile.environment_hash(files, capsule, salt)
    if h_e.value is None:
        finding.failed("1.4", ENVIRONMENT_TITLE, h_e.problem or "")
        return None
    finding.check(h_e.value == expected and h_e.problem is None, "1.4", ENVIRONMENT_TITLE,
                  f"h_e = {short(h_e.value)} {h_e.spelling}",
                  h_e.problem if h_e.value == expected else f"recomputed {short(h_e.value)}, certificate says {short(expected)}")
    return h_e.value


# ---- the commitment hash and the capture-code record --------------------------------------------------

def _check_commitment_hash(finding: Finding, x: list[str], expected: str) -> None:
    h_x = commitment_hash(x)
    finding.check(h_x == expected, "1.5", "The commitment hash is the hash of the five group hashes",
                  f"h_x = {short(h_x)}", f"H(enc(x)) = {short(h_x)}, certificate says {short(expected)}")


def _check_capture_code_record(finding: Finding, record: Mapping[str, Any] | None, files: dict[str, bytes] | None) -> None:
    if record is None:
        finding.unevaluated("1.6", CAPTURE_TITLE, "this bundle carries no capture-code record")
        return
    if files is None:
        finding.unevaluated("1.6", CAPTURE_TITLE, "the deposited files are not all in hand")
        return
    problems = _capture_record_problems(record, files)
    finding.check(not problems, "1.6", "The capture-code record coheres", "after-hashes and h_c^- match", "; ".join(problems))
    finding.unevaluated("1.7", "The added capture files are byte-identical to the schema's canonical files",
                        "the schema's capture/ folder describes the canonical files but does not yet freeze their bytes")


def _capture_record_problems(record: Mapping[str, Any], files: dict[str, bytes]) -> list[str]:
    """The record's after-hashes match the deposited files, and h_c^- recomputed from the
    before-hashes (added files absent, touched files at their before-hash) matches its value."""
    problems: list[str] = []
    salt = salt_of(files)
    touched: Mapping[str, list[str]] = record.get("touched", {})
    added = list(record.get("added", []))
    for path, (_before, after) in touched.items():
        if path not in files:
            problems.append(f"touched file {path!r} is not deposited")
        elif file_digest(path, files[path], salt) != after:
            problems.append(f"the after-hash of {path!r} does not match the deposited file")
    for path in added:
        if path not in files:
            problems.append(f"added file {path!r} is not deposited")
    excluded = set(added)
    pre = {p: file_digest(p, b, salt) for p, b in files.items() if is_code(p) and p not in excluded}
    for path, (before, _after) in touched.items():
        if path in pre:
            pre[path] = before
    h_c_pre = group_hash_from_digests(pre)
    if h_c_pre != record.get("code_hash_pre"):
        problems.append(f"h_c^- recomputed from the before-hashes is {short(h_c_pre)}, the record says {short(record.get('code_hash_pre'))}")
    return problems
