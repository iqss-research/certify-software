"""The certificate bundle: everything the check reads, in the layout the checker reads
(rulebook.bundle.layout_v1), assembled from the archive's stores (paper Appendix B, "Storage"
and "Interface").

The same parts serve the gate before the witness exists (assembled in memory) and the bundle
folder the archive serves afterwards. The folder is written whole beside its place and swapped
in, and the one zip the interface streams is replaced in one step, so a download never meets a
bundle half written; parts that have not changed since the last writing are not written again
(2026-10-18: four of eight large bundles were served cut short while a
later pass rewrote them).

The packed replication dataset in a bundle folder is a hard link to the stored copy under
store/packages, not a second copy (2026-10-30: the folder copies and the zips had doubled the test
server's archive, 50 GB for 144 certificates); the pass links a folder written as a copy before
then, and a file system that cannot link keeps the copy as before, as does Windows, where the stored
copy's read-only attribute would travel with the link and block a folder's removal. The zip beside the folder is a
cache: written when the folder is, kept for a week after it was last fetched, rebuilt on request.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import time
import zipfile
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rulebook import constants
from rulebook.bundle import BundleParts, Inclusion, MemoryBlobStore, RenewalPart, SignedHead, write_bundle
from rulebook.hashing import file_salt, salt_of, sha256_hex
from rulebook.pack import unpack
from rulebook.qrecords import parse_lines, withheld_fields

from .records import REFUSED, SUBMITTED
from .renewal import bundle_object_names, renewal_parts_for

if TYPE_CHECKING:
    from .service import Archive


def bundle_parts(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any], *, public: bool = False) -> BundleParts:
    """The parts of a certificate's bundle as the archive holds them now: the witness and the
    ledger proofs only once they exist. With `public`, a restricted deposit's bundle as it is
    served to anyone (paper S3.5): the signed documents, the custodian statement and the published
    Q, with the files and the evidence set withheld and an access note saying so; the archive's own
    checks always use the full parts."""
    heads: list[SignedHead] = []
    inclusions: dict[str, Inclusion] = {}
    _attach_line(archive, "D", deposit["ledger_position"], heads, inclusions)
    if submission["ledger_position"] is not None:
        _attach_line(archive, "W", submission["ledger_position"], heads, inclusions)
    blobs = {digest: archive.blobs.read(digest) for digest in submission["blobs"]}
    witness = submission["witness"]
    certificate_bytes = archive.blobs.read(submission["certificate_hash"])
    hook_records_hash = json.loads(certificate_bytes).get("hook_records_hash")
    withheld = public and deposit.get("restricted", False)
    superseded = _superseded_receipt(archive, deposit)
    estimates_hash = submission.get("public_estimates_hash")
    sensitivity_hash = submission.get("seed_sensitivity_hash")
    if withheld:
        published_q = archive.blobs.read(estimates_hash) if estimates_hash else None
        return _with_renewals(archive, deposit, submission, BundleParts(
            certificate_bytes=certificate_bytes, receipt=deposit["receipt"], witness=witness, heads=heads, inclusions=inclusions,
            manifests=[], transcripts={}, blobs=MemoryBlobStore({}),
            keylog_entries=_governing_entries(archive, [deposit["receipt"]["statement"]] + ([witness["statement"]] if witness else [])
                                              + [head.signed["statement"] for head in heads]),
            access={"restricted": True, "withheld": ["package.pack", "evidence/"], "request_access": deposit.get("access_request")},
            custody=submission.get("custody"),
            container_image=_image_note(archive, deposit),
            public_estimates=published_q,
            public_estimates_salt=_published_salt(archive, deposit, published_q),
            receipt_proof=archive.proofs.get(f"receipt-{deposit['receipt_hash']}.ots"),
            certificate_proof=archive.proofs.get(f"certificate-{submission['certificate_hash']}.ots"),
            superseded_receipt=superseded[0], superseded_receipt_proof=superseded[1],
        ))
    return _with_renewals(archive, deposit, submission, BundleParts(
        certificate_bytes=certificate_bytes,
        receipt=deposit["receipt"],
        witness=submission["witness"],
        heads=heads,
        inclusions=inclusions,
        manifests=json.loads(archive.blobs.read(submission["manifests_hash"])),
        transcripts={int(i): archive.blobs.read(digest) for i, digest in submission["transcripts"].items()},
        blobs=MemoryBlobStore(blobs),
        keylog_entries=_governing_entries(archive, [deposit["receipt"]["statement"]] + ([witness["statement"]] if witness else [])
                                          + [head.signed["statement"] for head in heads]),
        receipt_proof=archive.proofs.get(f"receipt-{deposit['receipt_hash']}.ots"),
        certificate_proof=archive.proofs.get(f"certificate-{submission['certificate_hash']}.ots"),
        closure_report=archive.blobs.read(deposit["closure_hash"]),
        hook_records=blobs.get(hook_records_hash) if hook_records_hash else None,
        custody=submission.get("custody"),
        container_image=_image_note(archive, deposit),
        public_estimates=archive.blobs.read(estimates_hash) if estimates_hash else None,
        seed_sensitivity=archive.blobs.read(sensitivity_hash) if sensitivity_hash else None,
        packed=archive.packages.read(deposit["package_hash"]),
        superseded_receipt=superseded[0], superseded_receipt_proof=superseded[1],
    ))


def _with_renewals(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any], parts: BundleParts) -> BundleParts:
    """The confirmed renewals under a successor hash function that cover the bundle's objects
    (renewal.py), and the key-log entries for the keys that signed them beside the others."""
    parts.renewals = renewal_parts_for(archive, bundle_object_names(parts, deposit, submission))
    if parts.renewals:
        signed = [parts.receipt["statement"]] + ([parts.witness["statement"]] if parts.witness else []) \
            + [head.signed["statement"] for head in parts.heads] + [renewal.signed["statement"] for renewal in parts.renewals]
        parts.keylog_entries = _governing_entries(archive, signed)
    return parts


def _image_note(archive: "Archive", deposit: dict[str, Any]) -> dict[str, Any] | None:
    """The bundle's note of the container image the deposit names (paper S2.1): its id, size and
    file hash, where the archive serves it, and whether anyone may fetch it."""
    digest = deposit.get("container_digest")
    record = archive.images.record(digest) if digest else None
    if record is None:
        return None
    return {"image_id": record["image_id"], "size": record["size"], "file_sha256": record["file_sha256"],
            "route": f"/image/{record['image_id']}", "public": bool(record["public"])}


def _superseded_receipt(archive: "Archive", deposit: dict[str, Any]) -> tuple[dict[str, Any] | None, bytes | None]:
    """For a receipt reissued for cause: the dead receipt and its proof, carried beside the successor (paper S3.1)."""
    dead_hash = deposit.get("supersedes_receipt_hash")
    dead = archive.deposits.get(dead_hash) if dead_hash else None
    if dead is None:
        return None, None
    return dead["receipt"], archive.proofs.get(f"receipt-{dead_hash}.ots")


def _published_salt(archive: "Archive", deposit: dict[str, Any], published_q: bytes | None) -> bytes | None:
    """The standalone Q's salt, published beside it only when the Q is released in full
    (2026-10-05): nothing is withheld then, and this one file's salt says nothing
    about the salt file or any other file, while it lets any reader check the Q against H(Q). A
    redacted Q gets none, or anyone could test guesses of its withheld values. The gate has
    already established that a Q with nothing withheld is the certified Q (finding 4.2)."""
    if published_q is None:
        return None
    records, problems = parse_lines(published_q)
    if problems or any(withheld_fields(record) for record in records):
        return None
    salt_file = salt_of(unpack(archive.packages.read(deposit["package_hash"])))
    return file_salt(salt_file, constants.PUBLIC_ESTIMATES_FILE) if salt_file is not None else None


def _governing_entries(archive: "Archive", statements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The key-log entries for the keys that signed D, W and the heads (paper S3.3): the newest
    entry per distinct key id, in the order the keys first appear."""
    entries: list[dict[str, Any]] = []
    for key_id in dict.fromkeys(s["protocol_context"]["key_id"] for s in statements):
        entry = archive.keylog.latest_signed_for(key_id)
        if entry is not None:
            entries.append(entry)
    return entries


def _attach_line(archive: "Archive", kind: str, position: int, heads: list[SignedHead], inclusions: dict[str, Inclusion]) -> None:
    """The inclusion proof of a line under the first signed head at or after it, when one exists."""
    head = archive.ledger.head_covering(position)
    if head is None:
        return
    size = head.signed["statement"]["size"]
    if all(h.signed["statement"]["size"] != size for h in heads):
        heads.append(head)
    inclusions[kind] = archive.ledger.inclusion(position, size)


BUNDLE_ZIP_SUFFIX = ".zip"
FINGERPRINT_FIELD = "bundle_fingerprint"          # on the submission record: the parts last written
PACKED_FILE = "package.pack"                      # the packed replication dataset's name in the bundle layout
ZIP_KEEP_SECONDS = 7 * 86400                      # a zip nobody fetched for this long goes in the pass and is rebuilt on the next request


def bundle_folder(archive: "Archive", certificate_hash: str) -> Path:
    return archive.state / "bundles" / certificate_hash


def bundle_zip_path(archive: "Archive", certificate_hash: str) -> Path:
    """The one zip the interface streams, beside the folder."""
    return archive.state / "bundles" / (certificate_hash + BUNDLE_ZIP_SUFFIX)


def write_submission_bundle(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any]) -> Path:
    """The folder /bundle serves (for a restricted deposit the public parts only) and its zip,
    written whole and swapped into place; nothing is written when the parts are the ones last
    written, which the submission record's fingerprint says. The caller stores the record."""
    certificate_hash = submission["certificate_hash"]
    folder, zip_path = bundle_folder(archive, certificate_hash), bundle_zip_path(archive, certificate_hash)
    parts = bundle_parts(archive, deposit, submission, public=True)
    fingerprint = bundle_fingerprint(parts)
    if submission.get(FINGERPRINT_FIELD) == fingerprint and folder.is_dir():
        return folder                           # the zip is a cache: its absence is no reason to write the folder again
    _write_whole(folder, parts, archive.packages.path(deposit["package_hash"]) if parts.packed is not None else None)
    write_zip_whole(zip_path, folder)
    submission[FINGERPRINT_FIELD] = fingerprint
    return folder


def bundle_fingerprint(parts: BundleParts) -> str:
    """What the bundle's parts hash to, the large immutable ones (the packed files, the blobs, the
    transcripts) by their digests: the same parts give the same fingerprint, so a pass that changed
    nothing writes nothing."""
    return sha256_hex(json.dumps(_fingerprint_value({name: getattr(parts, name) for name in BundleParts.__dataclass_fields__ if name != "blobs"}
                                                    | {"blobs": sorted(parts.blobs.names())}), sort_keys=True).encode("utf-8"))


def _fingerprint_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return sha256_hex(bytes(value))
    if isinstance(value, SignedHead):
        return {"signed": _fingerprint_value(value.signed), "proof": _fingerprint_value(value.proof)}
    if isinstance(value, RenewalPart):
        return {"position": value.position, "signed": _fingerprint_value(value.signed), "objects": _fingerprint_value(value.objects),
                "proof": _fingerprint_value(value.proof)}
    if isinstance(value, Inclusion):
        return value.to_mapping()
    if isinstance(value, dict):
        return {str(k): _fingerprint_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_fingerprint_value(v) for v in value]
    return value


def _write_whole(folder: Path, parts: BundleParts, stored: Path | None) -> None:
    """The bundle into a fresh sibling folder, then swapped in: the folder in place is renamed
    aside, the fresh one renamed into its place, the old one removed. A reader zipping the old
    folder by its path may see the swap; the interface streams the zip file instead. The packed
    file is a hard link to the stored copy `stored` when one is given; the bytes are written only
    when the file system refuses the link."""
    folder.parent.mkdir(parents=True, exist_ok=True)
    _remove_leftovers(folder)
    fresh, aside = folder.parent / f".writing-{folder.name}-{os.getpid()}", folder.parent / f".replaced-{folder.name}-{os.getpid()}"
    write_bundle(fresh, replace(parts, packed=None) if stored is not None else parts)
    if stored is not None and not _link(stored, fresh / PACKED_FILE):
        (fresh / PACKED_FILE).write_bytes(parts.packed)
    if folder.exists():
        os.rename(folder, aside)
    os.rename(fresh, folder)
    if aside.exists():
        shutil.rmtree(aside)


def _remove_leftovers(folder: Path) -> None:
    """Folders a writing that stopped halfway left beside the bundle (another process's too)."""
    for prefix in (".writing-", ".replaced-"):
        for leftover in folder.parent.glob(f"{prefix}{folder.name}-*"):
            shutil.rmtree(leftover, ignore_errors=True)


def write_zip_whole(zip_path: Path, folder: Path) -> Path:
    """The folder zipped into a file beside its final name, then moved into place in one step: a
    download open on the old file keeps reading the old file, whole."""
    handle, temporary = tempfile.mkstemp(dir=zip_path.parent, prefix=zip_path.name + ".", suffix=".writing")
    try:
        with os.fdopen(handle, "wb") as sink:
            _zip_folder(sink, folder)
        os.replace(temporary, zip_path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return zip_path


def link_package(folder: Path, stored: Path) -> bool:
    """The folder's packed file as a hard link to the stored copy: made when the folder holds a
    separate copy, left alone when it is the link already. False when the file system refused."""
    target = folder / PACKED_FILE
    if target.is_file() and os.path.samefile(target, stored):
        return True
    return _link(stored, target)


def _link(stored: Path, target: Path) -> bool:
    """A hard link at `target` to the stored copy, put in place in one step so a reader of the old
    name sees whole bytes either way; False when the file system cannot link (another device, or
    no hard links at all), in which case the caller keeps a copy."""
    if os.name == "nt":
        return False        # Windows: the stored copy's read-only attribute travels with a hard link and then blocks the
                            # removal of a replaced bundle folder (Windows, 2026-10-30)
    temporary = target.with_name(f".{target.name}.linking-{os.getpid()}")
    try:
        temporary.unlink(missing_ok=True)
        os.link(stored, temporary)
        os.replace(temporary, target)
    except OSError:
        temporary.unlink(missing_ok=True)
        return False
    return True


def link_bundle_packages(archive: "Archive") -> None:
    """Every served bundle's packed file as the stored copy itself: the folders written as copies
    before 30 October 2026 are linked here by the pass, once; afterwards this finds nothing to do.
    A restricted deposit's public bundle withholds the packed file and is left alone, and so is a
    bundle whose stored copy is missing or whose folder is being swapped this moment."""
    for certificate_hash in archive.submissions.keys():
        submission = archive.submissions.get(certificate_hash)
        if submission["state"] in (SUBMITTED, REFUSED):
            continue
        deposit = archive.deposits.get(submission["receipt_hash"])
        if deposit is None or deposit.get("restricted", False):
            continue
        folder = bundle_folder(archive, certificate_hash)
        try:
            if (folder / PACKED_FILE).is_file():
                link_package(folder, archive.packages.path(deposit["package_hash"]))
        except (KeyError, OSError):
            continue


def expire_bundle_zips(archive: "Archive", now: float | None = None) -> list[Path]:
    """Remove the zips nobody fetched for ZIP_KEEP_SECONDS (a zip's time is set when it is written
    and when it is served); each comes back from its folder on the next request. The paths removed."""
    folder = archive.state / "bundles"
    cutoff = (time.time() if now is None else now) - ZIP_KEEP_SECONDS
    removed: list[Path] = []
    for path in sorted(folder.glob(f"*{BUNDLE_ZIP_SUFFIX}")) if folder.is_dir() else []:
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
                removed.append(path)
        except FileNotFoundError:
            continue
    return removed


def zip_for_serving(archive: "Archive", certificate_hash: str) -> Path | None:
    """The complete zip of a certificate's bundle, as the file the interface streams: the one on
    disk, its time set to now so the pass keeps it another ZIP_KEEP_SECONDS; written here when the
    pass removed it or the bundle predates the zips; None when there is no bundle folder."""
    path, folder = bundle_zip_path(archive, certificate_hash), bundle_folder(archive, certificate_hash)
    if path.is_file():
        os.utime(path)
        return path
    if not folder.is_dir():
        return None
    return write_zip_whole(path, folder)


def evidence_files(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any]) -> dict[str, bytes]:
    """A restricted deposit's withheld pieces as files by path (paper S3.5, S8): the evidence set
    in the bundle layout's own names, and the packed files as package.pack. One list, for the zip
    the archive hands out and for the packed file a repository keeps under restricted access."""
    parts = bundle_parts(archive, deposit, submission)
    files: dict[str, bytes] = {"evidence/manifests.json": json.dumps([sorted(m.items()) for m in parts.manifests]).encode("utf-8")}
    for index, transcript in parts.transcripts.items():
        files[f"evidence/transcripts/step-{index}.txt"] = transcript
    for digest in parts.blobs.names():
        files[f"evidence/blobs/{digest}"] = parts.blobs.read(digest)
    if parts.closure_report is not None:
        files["evidence/closure-report.json"] = parts.closure_report
    if parts.hook_records is not None:
        files[f"evidence/{constants.HOOK_RECORDS_FILE}"] = parts.hook_records
    if parts.seed_sensitivity is not None:
        files[f"evidence/{constants.SEED_SENSITIVITY_FILE}"] = parts.seed_sensitivity
    if parts.packed is not None:
        files["package.pack"] = parts.packed
    return files


def evidence_zip(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any]) -> bytes:
    """The withheld pieces as one zip, for a reader the archive itself approves."""
    sink = io.BytesIO()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as archive_file:
        for path, data in evidence_files(archive, deposit, submission).items():
            archive_file.writestr(path, data)
    return sink.getvalue()


def bundle_zip(folder: Path) -> bytes:
    """The bundle folder as one zip in memory (the interface streams the written file instead)."""
    sink = io.BytesIO()
    _zip_folder(sink, folder)
    return sink.getvalue()


def _zip_folder(sink: Any, folder: Path) -> None:
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as archive_file:
        for path in sorted(p for p in folder.rglob("*") if p.is_file()):
            archive_file.write(path, path.relative_to(folder).as_posix())
