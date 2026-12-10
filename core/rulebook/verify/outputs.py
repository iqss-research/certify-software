"""Finding 3: the outputs match the certificate (paper 4.1).

o recomputed as the files of M_n new or changed against M_0; every output stored as bytes (or
listed as oversize); raw h_o over o enters the commitment; normalized h_o over the stored
outputs; each output's final hash is the last write a step recorded; the inventory by kind.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..bundle import Bundle, CertificateView
from ..classify import inventory
from ..hashing import file_digest, group_hash_from_digests
from ..normalization import normalize
from ..report import Finding
from .context import SALT_NOT_IN_HAND, Context, salt_missing, short

RAW_TITLE = "The raw output hash recomputes and enters the commitment"
STORED_TITLE = "Every output is stored as bytes that hash to its recorded value, or listed as oversize"
NORMALIZED_TITLE = "The normalized output hash recomputes"


@dataclass(frozen=True)
class StoredOutputs:
    """What the stored bytes of the outputs give, each blob read once."""
    intact: dict[str, bool]                # by digest: whether the stored bytes hash to their name
    normalized: dict[tuple[str, str], str]  # by (path, digest): the hash of the normalized bytes


def check_outputs(bundle: Bundle, ctx: Context) -> Finding:
    finding = Finding(3)
    cert = bundle.certificate
    manifests = bundle.manifests
    if len(manifests) < 2 and not (len(manifests) == 1 and not cert.steps):
        reason = bundle.withheld("the manifests and the stored outputs") if not manifests else None
        if reason:
            finding.unevaluated("3.1", "The outputs recompute from the manifests", reason)
        else:
            finding.failed("3.1", "The outputs recompute from the manifests", "the manifests a run leaves are not in hand (a missing piece, not a mismatch)")
        return finding
    outputs = {p: h for p, h in manifests[-1].items() if manifests[0].get(p) != h}
    stored = _read_stored(bundle, ctx, set(cert.outputs.files.items()) | set(outputs.items()))
    if salt_missing(ctx):                                        # the stored bytes cannot be checked against salted names
        finding.unevaluated("3.1", STORED_TITLE, SALT_NOT_IN_HAND)
    else:
        _check_stored(finding, cert, outputs, stored)
    hashed = _check_raw_hash(finding, bundle, cert, outputs, stored)
    if salt_missing(ctx):
        finding.unevaluated("3.3", NORMALIZED_TITLE, SALT_NOT_IN_HAND)
    else:
        _check_normalized_hash(finding, cert, hashed, stored)
    _check_last_writes(finding, cert, outputs)
    _check_inventory(finding, cert, outputs)
    return finding


def _read_stored(bundle: Bundle, ctx: Context, files: set[tuple[str, str]]) -> StoredOutputs:
    """Each (path, digest) of the recomputed and the declared outputs whose bytes are stored; a
    restricted deposit's names and normalized hashes are salted (paper S9)."""
    intact: dict[str, bool] = {}
    normalized: dict[tuple[str, str], str] = {}
    for path, digest in sorted(files):
        if bundle.blobs.has(digest):
            data = bundle.blobs.read(digest)
            intact[digest] = file_digest(path, data, ctx.salt) == digest
            normalized[(path, digest)] = file_digest(path, normalize(path, data, ctx.spellings), ctx.salt)
    return StoredOutputs(intact, normalized)


def _check_stored(finding: Finding, cert: CertificateView, outputs: dict[str, str], stored: StoredOutputs) -> None:
    oversize = set(cert.oversize)
    missing = [p for p, h in outputs.items() if h not in stored.intact and p not in oversize]
    corrupt = [p for p, h in outputs.items() if stored.intact.get(h) is False]
    finding.check(not missing and not corrupt, "3.1", STORED_TITLE,
                  f"{len(outputs)} outputs, {len(cert.oversize)} oversize",
                  (f"outputs kept as neither bytes nor oversize entries: {missing[:5]}" if missing
                   else f"stored outputs that do not hash to their names: {corrupt[:5]}"))


def _check_raw_hash(finding: Finding, bundle: Bundle, cert: CertificateView, outputs: dict[str, str], stored: StoredOutputs) -> dict[str, str]:
    """Part 3.2. Returns the set of files whose hashes make up h_o, as the profile spells it."""
    expected = cert.commitment[4]
    hashed = bundle.profile.hashed_outputs(outputs, cert.outputs.files, set(stored.intact))
    h_o = group_hash_from_digests(hashed.files)
    finding.check(hashed.problem is None and h_o == expected, "3.2", RAW_TITLE,
                  f"h_o = {short(h_o)} over {len(hashed.files)} files. {hashed.note}".strip(),
                  hashed.problem or f"recomputed {short(h_o)}, commitment carries {short(expected)}")
    return hashed.files


def _check_normalized_hash(finding: Finding, cert: CertificateView, hashed: dict[str, str], stored: StoredOutputs) -> None:
    normalized = {p: stored.normalized[(p, h)] for p, h in hashed.items() if (p, h) in stored.normalized}
    h_o_norm = group_hash_from_digests(normalized)
    finding.check(h_o_norm == cert.outputs.normalized_hash, "3.3", NORMALIZED_TITLE,
                  f"{short(h_o_norm)} over {len(normalized)} stored outputs",
                  f"recomputed {short(h_o_norm)}, certificate says {short(cert.outputs.normalized_hash)}")


def _check_last_writes(finding: Finding, cert: CertificateView, outputs: dict[str, str]) -> None:
    last_written: dict[str, str | None] = {}
    for step in cert.steps:
        for path, (_before, after) in step.written_files.items():
            last_written[path] = after
    inconsistent = [p for p, h in outputs.items() if last_written.get(p, "never") != h]
    finding.check(not inconsistent, "3.4", "Each output's hash is the last after-hash a step recorded for that path",
                  "", f"outputs whose recorded writes do not end at their final hash: {inconsistent[:5]}")


def _check_inventory(finding: Finding, cert: CertificateView, outputs: dict[str, str]) -> None:
    counts = inventory(outputs)
    finding.check(counts == cert.outputs.inventory, "3.5", "The output inventory by kind recomputes",
                  f"{counts}", f"recomputed {counts}, certificate says {cert.outputs.inventory}")
