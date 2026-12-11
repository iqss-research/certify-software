"""The model both layout readers fill: the profile, the views of the signed objects and the
certificate, the blob store, and the bundle itself.

The views are an adapter: the findings are written once against them, whatever layout the
folder had. For this project's layout they are filled from the validated objects of
`objects/`; for the earlier implementation's layout, from its own field names. View fields are
named as the schema's fields/ folder names the version-1 keys.

The profile is the other half of the adapter: it holds what the earlier protocol does
differently (the banner, the key id, the ledger document, the environment group, the output
list, whether the audit can be re-run), so no finding branches on which layout it was given.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .. import constants
from ..audit import AuditResult, audit
from ..ceilings import Ceilings
from ..classify import Partition, partition
from ..enc import enc
from ..hashing import group_hash, is_hex64, sha256_hex
from ..objects.custody import CustodyStatement
from ..objects.keylog import KeyLogEntry
from ..objects.renewal import RenewalStatement
from ..spellings import CURRENT, Spellings
from ..objects.pieces import SignedStatement, ToolBuild
from ..seeds import step_seed
from ..signatures import ArchiveKey, Signatures

# ---- the profile: where a protocol's spellings differ from version 1 --------------------------------

def _reseed_line_expression(framed: bool) -> re.Pattern[str]:
    """A re-mapped reseed line as the capture code prints it (RESEED_LINE_FORMAT), framed like the
    banner or bare; `k` is the author's argument as printed, `seed` the seed seated."""
    before_k, after_k = constants.RESEED_LINE_FORMAT.split("{k}")
    between, after_seed = after_k.split("{seed}")
    line = re.escape(before_k) + r"(?P<k>\S+)" + re.escape(between) + r"(?P<seed>\d+)" + re.escape(after_seed)
    if framed:
        line = re.escape(constants.BANNER_OPEN) + line + re.escape(constants.BANNER_CLOSE)
    return re.compile("^" + line + "$")


_RESEED_LINES = {framed: _reseed_line_expression(framed) for framed in (True, False)}


@dataclass(frozen=True)
class EnvironmentHash:
    """h_e as a profile recomputes it from the deposit in hand."""
    value: str | None                      # None when the capsule file the profile needs is not deposited
    spelling: str                          # how it was computed, for the report
    problem: str | None = None             # why the deposit does not stand beyond a hash mismatch


@dataclass(frozen=True)
class HashedOutputs:
    """The files whose hashes make up h_o under a profile, and what keeps that set from standing."""
    files: dict[str, str]
    problem: str | None = None
    note: str = ""


@dataclass(frozen=True)
class Profile:
    name: str
    banner_framed: bool                    # <<certified>>...<</certified>> around the seed banner and the reseed lines
    banner_uses_step_seed: bool            # the banner names s_i (version 1) or the run seed s
    key_id_over_pem_text: bool             # False: H(32 raw key bytes); True: H(the PEM text)
    signatures_doubled: bool               # True: every signature is an Ed25519 and an ML-DSA-87 pair under a key with both halves (version 1)
    ledger_document_includes_signature: bool
    capsule_deposited_as_file: bool        # True: h_e is the group hash over environment.json; False: H(enc(kappa))
    outputs_declared_by_certificate: bool  # the certificate's output list may add the tool's inventory file
    audit_patterns_published: bool         # the audit's pattern set is this rule book's, so the audit can be re-run
    closure_report_carried: bool           # the bundle carries the closure report, so its absence is a failure
    deposit_id_rule_published: bool        # the deposit identifier recomputes from H(P*) and the version
    package_absent_note: str               # what the report adds when P* is not in hand
    known_marks: tuple[str, ...]
    notes: tuple[str, ...] = ()

    # ---- the seed banner and the reseed lines

    def banner_seed(self, run_seed: int, step_index: int) -> int:
        return step_seed(run_seed, step_index) if self.banner_uses_step_seed else run_seed

    def expected_banner(self, run_seed: int, step_index: int) -> str:
        line = constants.BANNER_FORMAT.format(seed=self.banner_seed(run_seed, step_index))
        return constants.BANNER_OPEN + line + constants.BANNER_CLOSE if self.banner_framed else line

    def banner_seed_description(self) -> str:
        return "its step seed s_i" if self.banner_uses_step_seed else "the run seed s (profile spelling)"

    def match_reseed_line(self, line: str) -> re.Match[str] | None:
        return _RESEED_LINES[self.banner_framed].match(line)

    # ---- keys and ledger documents

    def archive_key_id(self, archive_key: ArchiveKey) -> str:
        return archive_key.pem_text_hash if self.key_id_over_pem_text else archive_key.key_id

    def ledger_document_hash(self, statement: Mapping[str, Any], signatures: Signatures | str) -> str:
        """H(enc(document)) as this profile spells the document: the statement with its two signatures
        (version 1), or the statement alone (the earlier implementation)."""
        if self.ledger_document_includes_signature:
            if isinstance(signatures, str) or signatures.mldsa87 is None:
                raise ValueError("a version-1 ledger document carries both signatures")
            return sha256_hex(enc(SignedStatement(statement, signatures.ed25519, signatures.mldsa87).to_mapping()))
        return sha256_hex(enc(statement))

    # ---- the deposit's groups, its audit and its outputs

    def rerun_audit(self, files: Mapping[str, bytes], spellings: Spellings = CURRENT) -> AuditResult | None:
        """The dependency audit over P* under the certificate's spellings, or None when this profile's pattern set is not published."""
        return audit(files, spellings) if self.audit_patterns_published else None

    def groups(self, files: Mapping[str, bytes], data_paths: list[str] | None) -> Partition:
        """The deposit split into the paper's groups; where no capsule file is deposited, a file
        that happens to carry its name is an ordinary input."""
        groups = partition(files, data_paths)
        if not self.capsule_deposited_as_file and groups.inputs is not None:
            groups.inputs.update(groups.environment)
        return groups

    def environment_hash(self, files: Mapping[str, bytes], capsule: Mapping[str, Any], salt: bytes | None = None) -> EnvironmentHash:
        if not self.capsule_deposited_as_file:
            return EnvironmentHash(sha256_hex(enc(capsule)), "as H(enc(kappa)) (profile spelling: no environment.json file)")
        capsule_bytes = files.get(constants.CAPSULE_PATH)
        if capsule_bytes is None:
            return EnvironmentHash(None, "", f"no {constants.CAPSULE_PATH} among the deposited files")
        return EnvironmentHash(group_hash({constants.CAPSULE_PATH: capsule_bytes}, salt),
                               f"over {constants.CAPSULE_PATH}, which is the capsule the certificate carries",
                               None if capsule_bytes == enc(capsule) else "the deposited capsule file is not the capsule the certificate carries")

    def hashed_outputs(self, recomputed: dict[str, str], declared: Mapping[str, str], stored: Collection[str]) -> HashedOutputs:
        """The set h_o is taken over: the outputs recomputed from the manifests, which the
        certificate's list must equal; or, where the certificate may add the tool's own inventory
        file, its list, provided it holds every recomputed output and every extra file is stored."""
        if not self.outputs_declared_by_certificate:
            differs = dict(declared) != recomputed
            return HashedOutputs(recomputed, "the certificate's output list differs from the manifests' outputs" if differs else None)
        extras = {p: h for p, h in declared.items() if p not in recomputed}
        undeclared = sorted(p for p, h in recomputed.items() if declared.get(p) != h)
        unstored = [p for p, h in extras.items() if h not in stored]
        problem = (f"outputs the certificate does not declare as recomputed: {undeclared[:5]}" if undeclared
                   else f"declared extra outputs not stored as bytes: {unstored[:5]}" if unstored else None)
        note = (f"profile spelling: the certificate's output list adds {sorted(extras)} beyond the manifests' {len(recomputed)} outputs"
                if extras else "")
        return HashedOutputs(dict(declared), problem, note)


V1_PROFILE = Profile(
    name="version 1",
    banner_framed=True,
    banner_uses_step_seed=True,
    key_id_over_pem_text=False,
    signatures_doubled=True,
    ledger_document_includes_signature=True,
    capsule_deposited_as_file=True,
    outputs_declared_by_certificate=False,
    audit_patterns_published=True,
    closure_report_carried=True,
    deposit_id_rule_published=True,
    package_absent_note="; give it with --package",
    known_marks=constants.EXCEPTION_MARKS,
)

LEGACY_V5_PROFILE = Profile(
    name="reproai-cert-v5 (the earlier implementation, September 2026)",
    banner_framed=False,
    banner_uses_step_seed=False,
    key_id_over_pem_text=True,
    signatures_doubled=False,
    ledger_document_includes_signature=False,
    capsule_deposited_as_file=False,
    outputs_declared_by_certificate=True,
    audit_patterns_published=False,
    closure_report_carried=False,
    deposit_id_rule_published=False,
    package_absent_note=" (profile spelling: the receipt's package hash is over a zip container, not pack())",
    known_marks=("disclosed-T2", "unmasked-reseed"),
    notes=(
        "the seed banner is unframed and names the run seed s at every step (profile run-seed-v1, paper Table 2)",
        "the archive key id is the hash of the key's PEM text, not of the raw key bytes",
        "a ledger entry names the hash of the signed statement alone, without its signature",
        "the environment hash is H(enc(kappa)); no environment.json file is deposited",
        "the certificate counts the tool's own output-inventory file among the outputs",
        "the receipt carries no schema hash, closure hash, or tool build; the package hash is the hash of a zip container, not of pack()",
        "the bundle carries no closure report, capture files, key-log entry, or head timestamp proof",
    ),
)


# ---- views of the signed objects ---------------------------------------------------------------------

@dataclass
class StepView:
    index: int
    script: str
    language: str | None
    completed: bool                        # the per-language success test the recorder applied
    exit_code: int
    pre_state_root: str
    written_files: dict[str, tuple[str | None, str | None]]
    transcript_hash: str
    capture_file_hash: str | None
    processes: list[Any]                   # observed processes, each [pid, ppid, exe, H_exe, cmdline, first, last]
    sampler: str | None
    delta_ms: int | None
    record: Mapping[str, Any]              # the record exactly as hashed into R_T


@dataclass
class ReceiptView:
    statement: Mapping[str, Any]
    signatures: Signatures
    id: str
    package_hash: str
    group_hashes: tuple[str, str, str, str]
    arrival_unix: int
    uploader: str
    identity_assurance: str
    predecessor: str | None
    protocol_version: str
    schema: str | None
    key_id: str
    tool_build: tuple[str, str] | None
    ledger_position: int
    freshness_pulse: Mapping[str, Any]
    pulse_asserted_time: int | None        # the archive's own claim of the block's time, if it made one
    nonce: str
    seed: int
    closure_hash: str | None
    supersedes: list[Any] | None           # [document hash of the dead receipt, its confirmed time, or null when abandoned at the attestation deadline]
    seed_proof: str | None = None          # phi, the 80-byte seed proof (none before 12 October 2026)
    chain_index: int | None = None         # l, the receipt's index in its key's one-way chain (every version-1 receipt; none in the earlier implementation's)
    chain_link: str | None = None          # chi_l, the 32-byte link the seed took, as hex
    ceilings: Ceilings | None = None       # the archive's size, entry and blob ceilings applied to the deposit (none before 8 December 2026)

    @property
    def signature(self) -> str:
        """The Ed25519 signature alone (the spelling before the double signatures)."""
        return self.signatures.ed25519


@dataclass
class WitnessView:
    statement: Mapping[str, Any]
    signatures: Signatures
    H_enc_rho: str
    protocol_version: str
    schema: str | None
    key_id: str
    ledger_position: int
    submitter: str | None
    signature_time: int

    @property
    def signature(self) -> str:
        return self.signatures.ed25519


@dataclass
class HeadView:
    statement: Mapping[str, Any]
    signatures: Signatures
    size: int
    root: str
    tree_hash: str | None
    time: int
    key_id: str
    protocol_version: str
    proof: bytes | None

    @property
    def signature(self) -> str:
        return self.signatures.ed25519


@dataclass
class InclusionView:
    kind: str
    entry: list[Any]
    path: list[bytes]
    head: HeadView


@dataclass(frozen=True)
class AccessView:
    """access.json: what the archive withheld from this reader (paper S3.5 and S4): for a deposit
    under restricted access, the files and the evidence set go only to approved readers while the
    certificate and the signed documents stay public. A finding that needs a withheld piece is
    then unevaluated, never failed; without this note a missing piece is a failure that names it.
    The note can only ever soften a verdict from failed to unevaluated, never to passed."""
    restricted: bool
    withheld: list[str]
    request_access: str | None

    def reason(self, piece: str) -> str:
        text = f"the deposit is under restricted access and {piece} was not served to this reader"
        return text + (f"; request access: {self.request_access}" if self.request_access else "")


@dataclass(frozen=True)
class CustodyView:
    """custody.json: a secure facility's signed statement over this certificate (paper S3.5)."""
    statement: Mapping[str, Any]
    signatures: Signatures
    custody: CustodyStatement

    @property
    def signature(self) -> str:
        return self.signatures.ed25519

    @property
    def key_id(self) -> str:
        return self.custody.key_id

    @property
    def certificate_hash(self) -> str:
        return self.custody.certificate_hash


@dataclass(frozen=True)
class KeyLogEntryView:
    """One signed key-log entry K as the bundle carries it (paper S3.3: the entries for the keys
    that signed D, W and the heads covering their lines). Its own signature is the root's; a
    reader trusts the key it names only after checking that signature under the pinned root."""
    statement: Mapping[str, Any]
    signatures: Signatures
    entry: KeyLogEntry

    @property
    def signature(self) -> str:
        return self.signatures.ed25519

    @property
    def key_id(self) -> str:
        return self.entry["key_id"]

    @property
    def public_key(self) -> str:
        return self.entry["public_key"]

    @property
    def mldsa_public_key(self) -> str:
        """The ML-DSA-87 key that signs beside the Ed25519 key."""
        return self.entry.mldsa_public_key

    @property
    def root_key_id(self) -> str:
        """The key id of the root that signed the entry (the entry's protocol context names it)."""
        return self.entry["protocol_context"]["key_id"]

    @property
    def seed_public_key(self) -> str:
        return self.entry.seed_public_key

    @property
    def seed_chain_anchor(self) -> str:
        """chi_0 of the one-way chain beside the seed key."""
        return self.entry.seed_chain_anchor

    @property
    def valid_from(self) -> int:
        return self.entry["valid_from"]

    def valid_at(self, t: int) -> bool:
        return self.entry.valid_at(t)

    def build_listed(self, tool: ToolBuild) -> bool:
        """Whether the build appears in the entry's recognized list at all (its interval is judged
        at a public date the reader may not have)."""
        return any(b["v_tool"] == tool.version and b["h_tool"] == tool.hash for b in self.entry["recognized_builds"])

    def build_recognized_at(self, tool: ToolBuild, t: int) -> bool:
        return self.entry.build_recognized_at(tool, t)

    def custodian_key(self, key_id: str) -> str | None:
        return self.entry.custodian_key(key_id)

    def custodian_keys(self, key_id: str) -> tuple[str, str | None] | None:
        return self.entry.custodian_keys(key_id)


@dataclass(frozen=True)
class RenewalObject:
    """One object of this bundle under a renewal (renewals/<position>.json): the role the reader
    finds it by, its kind and SHA-256 name in the renewal's leaf, its digest under the successor
    function, and its leaf's index and path to the renewal's root."""
    role: str
    kind: str
    name: str
    digest: str
    index: int
    path: list[bytes]


@dataclass
class RenewalView:
    """A renewal the bundle is under (paper S8, "Renewal"; renewal.md): the archive's signed
    statement, the objects of this bundle it lists, and its timestamp."""
    position: int                          # the renewal's ledger line
    statement: Mapping[str, Any]
    signatures: Signatures
    renewal: RenewalStatement
    objects: list[RenewalObject]
    proof: bytes | None

    @property
    def hash_name(self) -> str:
        return self.renewal.hash_name

    @property
    def size(self) -> int:
        return self.renewal.size

    @property
    def root(self) -> str:
        return self.renewal.root

    @property
    def key_id(self) -> str:
        return self.renewal.key_id

    @property
    def previous(self) -> str | None:
        return self.renewal.previous


# ---- the certificate, in pieces ---------------------------------------------------------------------

@dataclass
class OutputsView:
    files: dict[str, str]
    normalized_hash: str
    inventory: dict[str, int]


@dataclass
class ClosureView:
    tier: str
    report_hash: str | None


@dataclass
class EstimatesView:
    count: int
    hash: str


@dataclass
class AuditView:
    undeclared: int | None
    reseeds: list[Any]                     # [path, line, form] lines (version 1) or the profile's records
    external: list[Any]
    reached: list[Any]
    artifacts: list[Any] = field(default_factory=list)   # [path, registry digest or null]: the compiled files the audit cannot read


@dataclass
class CoverageView:
    pair: tuple[int, int] | None           # (n_c, n) when the certificate records the paper's pair
    note: str | None


@dataclass
class CertificateView:
    mapping: Mapping[str, Any]
    raw_bytes: bytes                       # exactly what W and pi cover
    protocol_version: str
    schema: str | None
    commitment: list[str]
    commitment_hash: str
    final_manifest_root: str | None
    predecessor: str | None
    environment: Mapping[str, Any]
    capture_code: Mapping[str, Any] | None
    closure: ClosureView
    exception_mark: list[str]
    seed: int
    nonce: str
    targets: list[str]
    steps: list[StepView]
    trace_root: str
    outputs: OutputsView
    estimates: EstimatesView | None
    audit: AuditView
    coverage: CoverageView
    oversize: list[str]
    tool_build: tuple[str, str] | None
    hook_records_hash: str | None          # H of the hook-record file in the evidence set; None before 5 October 2026
    spot_check: Mapping[str, Any] | None = None   # the spot-check record (paper S3.2); None before 13 October 2026, or with nothing declared


# ---- the evidence store and the bundle -----------------------------------------------------------------

class BlobStore(Protocol):
    """Content-addressed files: the name of a file is the hash of its bytes."""

    def has(self, digest: str) -> bool: ...

    def read(self, digest: str) -> bytes: ...

    def names(self) -> list[str]: ...


class FolderBlobStore:
    """Blobs kept as files in one folder, each named by its hash."""

    def __init__(self, folder: Path | None):
        self.folder = folder

    def has(self, digest: str) -> bool:
        """Only a 64-character hash names a blob, so no other name reaches outside the folder."""
        return self.folder is not None and is_hex64(digest) and (self.folder / digest).is_file()

    def read(self, digest: str) -> bytes:
        if not self.has(digest):
            raise KeyError(digest)
        return (self.folder / digest).read_bytes()

    def names(self) -> list[str]:
        if self.folder is None or not self.folder.is_dir():
            return []
        return sorted(p.name for p in self.folder.iterdir() if p.is_file())


class MemoryBlobStore:
    """Blobs held in memory, for a gate that checks material before it is stored as a bundle."""

    def __init__(self, blobs: Mapping[str, bytes]):
        self.blobs = dict(blobs)

    def has(self, digest: str) -> bool:
        return digest in self.blobs

    def read(self, digest: str) -> bytes:
        return self.blobs[digest]

    def names(self) -> list[str]:
        return sorted(self.blobs)


@dataclass
class Bundle:
    folder: Path
    profile: Profile
    certificate: CertificateView
    receipt: ReceiptView
    witness: WitnessView | None            # None only for the archive's gate, before W is signed
    inclusions: dict[str, InclusionView]
    heads: list[HeadView]
    keylog_entries: list[KeyLogEntryView]   # the governing key-log entries the bundle carries (may be empty)
    access: AccessView | None               # the archive's note of what it withheld (a restricted deposit)
    custody: CustodyView | None             # a secure facility's statement, when the bundle carries one
    receipt_proof: bytes | None
    certificate_proof: bytes | None
    manifests: list[dict[str, str]]
    transcripts: dict[int, bytes]
    blobs: BlobStore
    closure_report: bytes | None
    hook_records: bytes | None             # evidence/hook-records.jsonl, when carried
    public_estimates: bytes | None         # estimates.json: a restricted deposit's standalone or redacted Q, when carried
    public_estimates_salt: bytes | None    # estimates.salt: the standalone Q's salt, published only beside a Q released in full
    seed_sensitivity: bytes | None         # evidence/seed-sensitivity.json: a restricted deposit's per-estimate rows, when carried
    package_files: dict[str, bytes] | None
    notes: list[str] = field(default_factory=list)
    superseded_receipt: ReceiptView | None = None   # the dead receipt a reissue for cause names (paper S3.1), when carried
    superseded_receipt_proof: bytes | None = None   # its own timestamp proof
    container_image: Mapping[str, Any] | None = None   # container-image.json: the archive's note of the stored image (paper S2.1), when carried
    renewals: list[RenewalView] = field(default_factory=list)   # the renewals under a successor hash function this bundle is under, by position

    def keylog_entry_for(self, key_id: str) -> KeyLogEntryView | None:
        """The newest entry the bundle carries for a key id, or None."""
        matching = [e for e in self.keylog_entries if e.key_id == key_id]
        return max(matching, key=lambda e: e.valid_from) if matching else None

    def withheld(self, piece: str) -> str | None:
        """The reason a finding is unevaluated rather than failed when `piece` is absent: the
        archive's note that this deposit's files are restricted; None when nothing was withheld."""
        return self.access.reason(piece) if self.access is not None and self.access.restricted else None
