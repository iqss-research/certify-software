"""The Dataverse side of confidential data (paper 3.5; S3.5, S8; 2026-10-03 and
2026-10-05, question 5): the archive's "restricted access" is the repository's own, so a
restricted deposit's packed files and its evidence are restricted files of the dataset, whose
owner approves readers, with the version's Terms of Access saying what they are; the public
bundle's access note says where to ask; and a licensed-data deposit's salt file is a restricted
file the author places beside them.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from archive_service.bundles import evidence_files
from archive_service.service import Archive
from rulebook.pack import pack

HELD_SALT_FILENAME = "held-salt.bin"          # the licensed data's salt file, as the author uploads it (restricted)


def access_request_note(dataset_url: str) -> str:
    """Where a reader of the public bundle asks for the withheld pieces (access.json)."""
    return f"ask the dataset's owner for access to its restricted files at {dataset_url}"


def terms_of_access(*, dataset_url: str, package_filename: str, evidence_filename: str, restricted: bool,
                    held: Sequence[dict[str, str]], bundle_url: str | None) -> str:
    """The version's Terms of Access, in plain words: what the restricted files are, who approves,
    what stays public, and, for licensed data the author holds, which data and whose terms."""
    sentences: list[str] = []
    if restricted:
        sentences.append(f"{package_filename} is the certified replication dataset and {evidence_filename} the certified run's "
                         "evidence (transcripts, written files, manifests). Both are restricted: request access and the dataset's owner "
                         "approves readers under the data's own terms. A reader with both checks the certificate in full; everyone else "
                         "checks the signed documents and the published estimates")
        sentences[-1] += f" in the certificate bundle at {bundle_url}." if bundle_url else "."
    licensed = [h for h in held if h.get("custodian") == "author"]
    facility = [h for h in held if h.get("custodian") != "author"]
    if licensed:
        names = ", ".join(f"{h['source']} ({h['version']})" for h in licensed)
        sentences.append(f"The data {names} are licensed to the author and not deposited; the replication dataset declares their "
                         f"salted fingerprints. {HELD_SALT_FILENAME} is the salt file of those fingerprints, restricted: a reader who holds "
                         "the same data under the same license requests it to check them.")
    if facility:
        names = ", ".join(f"{h['source']} ({h['version']}) at {h['custodian']}" for h in facility)
        sentences.append(f"The data {names} stay inside the secure facility named; the facility's signed custodian statement "
                         "travels with the certificate.")
    sentences.append(f"Dataset: {dataset_url}.")
    return " ".join(sentences)


def evidence_pack(archive: Archive, deposit: dict[str, Any], submission: dict[str, Any]) -> bytes:
    """A restricted deposit's evidence as one packed file for the dataset (the pack format, which
    Dataverse stores whole where a zip would be unpacked); the packed replication dataset is its
    own restricted file, so it is left out. A reader opens it with `rulebook unpack`."""
    return pack({path: data for path, data in evidence_files(archive, deposit, submission).items() if path != "package.pack"})
