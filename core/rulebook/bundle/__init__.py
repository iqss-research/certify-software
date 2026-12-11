"""Reading a certificate folder into one model the findings can check (paper 4, "Verify").

Two layouts are read, each in its own module: this project's own (`layout_v1`) and the one
the earlier implementation's certificates use (`layout_legacy`). Both
produce the same `Bundle` (see `model`), and a `Profile` holds what the earlier protocol does
differently from version 1, so the findings are written once and can say under which spelling
they evaluated a part. A folder either reader cannot read raises BundleError.
"""

from __future__ import annotations

from pathlib import Path

from .common import BundleError, load_package
from .layout_legacy import LEGACY_FILES, read_legacy
from .layout_v1 import V1_FILES, BundleParts, Inclusion, RenewalPart, SignedHead, assemble, read_parts, read_v1, write_bundle
from .model import (
    LEGACY_V5_PROFILE,
    V1_PROFILE,
    AccessView,
    AuditView,
    CustodyView,
    BlobStore,
    Bundle,
    CertificateView,
    ClosureView,
    CoverageView,
    EstimatesView,
    FolderBlobStore,
    HeadView,
    InclusionView,
    KeyLogEntryView,
    MemoryBlobStore,
    OutputsView,
    Profile,
    ReceiptView,
    RenewalObject,
    RenewalView,
    StepView,
    WitnessView,
)

__all__ = [
    "AccessView", "AuditView", "BlobStore", "Bundle", "BundleError", "BundleParts", "CertificateView", "ClosureView", "CoverageView", "CustodyView",
    "EstimatesView", "FolderBlobStore", "HeadView", "Inclusion", "InclusionView", "KeyLogEntryView", "LEGACY_V5_PROFILE", "MemoryBlobStore",
    "OutputsView", "Profile", "ReceiptView", "RenewalObject", "RenewalPart", "RenewalView", "SignedHead", "StepView", "V1_PROFILE", "WitnessView", "assemble",
    "detect_layout", "load_package", "read_bundle", "read_parts", "write_bundle",
]


def detect_layout(folder: Path) -> str:
    """Which layout a folder has: "v1" or "legacy-v5". Raises BundleError for anything else.

    V1_FILES leaves out the witness, so a folder with a certificate and a receipt but no witness
    yet is still this project's layout."""
    if all((folder / name).is_file() for name in V1_FILES):
        return "v1"
    if all((folder / name).is_file() for name in LEGACY_FILES):
        return "legacy-v5"
    raise BundleError(
        f"{folder} is not a certificate folder this checker reads: expected {', '.join(V1_FILES)} "
        f"(this project's layout) or {', '.join(LEGACY_FILES)} (the earlier implementation's)"
    )


def read_bundle(folder: str | Path, package: str | Path | None = None) -> Bundle:
    """The bundle in a folder; `package` optionally supplies P* as a packed file or a folder."""
    folder = Path(folder)
    if not folder.is_dir():
        raise BundleError(f"{folder} is not a folder")
    bundle = read_v1(folder) if detect_layout(folder) == "v1" else read_legacy(folder)
    if package is not None:
        bundle.package_files = load_package(Path(package))
        bundle.notes.append(f"the closed replication dataset P* was taken from {package}")
    return bundle
