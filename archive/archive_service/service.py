"""The archive service: the duties composed over one state folder (paper Appendix B).

    <state>/archive.json          name, creation time, which pulse source and timestamp service
    <state>/keys/                 the signing key and the seed key (owner-only permission); the wallet's key once the Bitcoin
                                  attestor is enabled (wallet.py)
    <state>/keylog.jsonl          the root-signed key-log entries
    <state>/root.pub.pem          the root's public key: what the archive pins for its own checks of its key log, and what
                                  readers fetch at /rootkey (the private half never enters this folder)
    <state>/accounts.json         uploader accounts (hashed secrets)
    <state>/ledger/               entries, documents by hash, signed heads and their proofs
    <state>/store/packages/       packed replication datasets by H(P*)
    <state>/store/blobs/          evidence: closure reports, certificates, manifests, transcripts, written files
    <state>/store/images/         container images by their id (kappa's container_digest), outside the size ceiling (paper S2.1)
    <state>/proofs/               timestamp proofs of receipts and certificates, and the renewals' timestamps
    <state>/renewals/             the renewals under a successor hash function, each with its leaves (renewal.py)
    <state>/headers/              the stored chain of Bitcoin block headers (headers.py), read in place of the explorer and served
    <state>/deposits/, deposits-by-id/, submissions/, heads-confirmed/   records
    <state>/bundles/<H(enc(rho))>/  the certificate folders the interface serves; package.pack in each is a hard link to the stored copy
    <state>/bundles/<H(enc(rho))>.zip  the zip the interface streams, a cache kept a week after its last fetch
    <state>/worklog/              notes of work in progress, for crash recovery
"""

from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rulebook import constants
from rulebook.bundle import BundleParts
from rulebook.ceilings import Ceilings, CeilingsError
from rulebook.enc import enc
from rulebook.hashing import group_hash, sha256
from rulebook.objects import LedgerSnapshot, SignedStatement, archive_identity, protocol_context
from rulebook.signatures import ArchiveKey, SigningPair, public_key_from_hex
from rulebook.verify.keys import TrustAnchors

from .filelock import try_lock, unlock
from . import records
from .accounts import Accounts
from .attest import Attestor, BitcoinAttestor, attestor_from_config, bitcoin_config
from .bundles import bundle_parts, write_submission_bundle, zip_for_serving
from .clock import Clock, SystemClock
from .deposit import DepositOutcome, DepositRequest, deposit
from .headers import HEADERS_PER_ROUND, Esplora, FetchSummary, HeaderStore, fetch
from .images import ImageError, ImageStore
from .keylog import KeyLog, KeyLogEntry, key_entry
from .keys import ROOT_PUBLIC_FILE, SigningKeys, generate_signing_keys, load_signing_keys, refuse_inside_repository, save_signing_keys
from .later_pass import PassSummary, run_pass
from .ledger import Ledger
from .operator import OperatorSecret
from .pulse import EsploraPulse, PulseReading, PulseSource, StandInPulse
from .readable import version_key
from .renewal import RenewalError, RenewalStore, checked_settings as checked_renewal_settings, default_settings as default_renewal_settings, renew, renewal_status
from .seedchain import COUNTER_FILE
from .seal import SubmissionOutcome, SubmissionRequest, submit
from .storage import BytesFiles, ContentStore, JsonRecords, write_durably
from .timestamps import DEFAULT_CALENDARS, OpenTimestampsService, StandInTimestamps, TimestampService, TimestampUnavailable
from .worklog import WorkLog

EMPTY_GROUP_HASH = group_hash({})          # the hash of a group with no files, which every such deposit shares
CONFIG_FILE = "archive.json"
SERVICE_LOCK_FILE = "service.lock"     # held by the process that serves; the operator's key changes refuse while it is held
STAGED_KEYS_FOLDER = "keys-next"       # a rotation's new keys, saved before their entry and swapped in after it


class ArchiveError(Exception):
    """A state folder that is not an archive, or an operation the archive cannot perform."""


@dataclass
class ArchiveConfig:
    name: str
    created: int
    pulse: dict[str, Any]                  # {"kind": "esplora", "base_url": ...}
    timestamps: dict[str, Any]             # {"kind": "opentimestamps", "calendars": [...], "explorer_url": ...}
    oldest_readable_build: str | None = None   # the oldest certify version that can read what the archive issues (readable.py)
    attestor: dict[str, Any] = field(default_factory=lambda: {"kind": "none"})   # the archive's own attestation at the deadline (attest.py)
    ceilings: Ceilings = field(default_factory=Ceilings.former)   # this archive's size, entry and blob ceilings (rulebook.ceilings; 8 December 2026)
    renewal: dict[str, Any] = field(default_factory=default_renewal_settings)   # {"hash": successor function, "interval_seconds": ...} (renewal.py)

    def to_mapping(self) -> dict[str, Any]:
        mapping = {"name": self.name, "created": self.created, "pulse": self.pulse, "timestamps": self.timestamps, "attestor": self.attestor,
                   "ceilings": self.ceilings.to_mapping(), "renewal": self.renewal}
        if self.oldest_readable_build is not None:
            mapping["oldest_readable_build"] = self.oldest_readable_build
        return mapping

    @classmethod
    def from_mapping(cls, m: dict[str, Any]) -> "ArchiveConfig":
        """An archive.json from before 8 December 2026 names no ceilings: it held deposits to the
        former constants, which stay its ceilings until the operator sets others. One from before
        11 December 2026 names no renewal settings and has the defaults."""
        try:
            ceilings = Ceilings.former() if m.get("ceilings") is None else Ceilings.from_mapping(m["ceilings"], where=f"{CONFIG_FILE} ceilings")
            renewal = checked_renewal_settings(m.get("renewal"))
        except (CeilingsError, RenewalError) as exc:
            raise ArchiveError(str(exc)) from exc
        return cls(m["name"], m["created"], m["pulse"], m["timestamps"], m.get("oldest_readable_build"), m.get("attestor") or {"kind": "none"},
                   ceilings, renewal)


class AuthorizationRefused(ArchiveError):
    """An account may not authorize what it asked to (paper S8: only the depositing account authorizes a submitter)."""


class OperatorRefused(ArchiveError):
    """An operator action without the operator's secret."""


class ServiceHold:
    """The lock a serving process holds on the state folder (service.lock): the operator's changes
    to the keys and the key log refuse while it is held (7 December 2026: a running
    service keeps its keys, key log and ledger in memory, would go on signing under a retired key,
    and would append over the lines a second process wrote). The lock goes with the process, so a
    crash leaves nothing stale behind."""

    def __init__(self, path: Path):
        self.path = path
        self._file = os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), "r+")
        try:
            try_lock(self._file)
        except OSError as exc:
            self._file.close()
            raise ArchiveError(f"another process serves this archive ({_lock_holder(path)}); stop it first") from exc
        self._file.seek(0)
        self._file.truncate()
        self._file.write(f"{os.getpid()}\n")
        self._file.flush()

    def release(self) -> None:
        if self._file is not None:
            unlock(self._file)
            self._file.close()
            self._file = None

    def __enter__(self) -> "ServiceHold":
        return self

    def __exit__(self, *exc) -> None:
        self.release()


def _finish_interrupted_key_swap(state: Path) -> None:
    """A rotation that crashed between its two renames: the old keys folder already retired, the
    staged folder not yet in its place (Archive._finish_key_swap)."""
    staged, keys = state / STAGED_KEYS_FOLDER, state / "keys"
    if staged.is_dir() and not keys.exists():
        staged.rename(keys)


def _lock_holder(path: Path) -> str:
    try:
        return f"pid {path.read_text().strip()}"
    except OSError:
        return "pid unknown"


class Archive:
    def __init__(self, state: Path, *, clock: Clock | None = None, pulse: PulseSource | None = None,
                 timestamps: TimestampService | None = None, attestor: Attestor | None = None):
        self.state = Path(state)
        config_path = self.state / CONFIG_FILE
        if not config_path.is_file():
            raise ArchiveError(f"{self.state} is not an archive state folder (no {CONFIG_FILE}); initialize it first")
        self.config = ArchiveConfig.from_mapping(json.loads(config_path.read_text()))
        self.clock: Clock = clock or SystemClock()
        self.headers = HeaderStore(self.state / "headers")        # the stored block-header chain, read before the explorer is asked
        self.pulse: PulseSource = pulse or _pulse_from_config(self.config.pulse, self.headers)
        self.timestamps: TimestampService = timestamps or _timestamps_from_config(self.config.timestamps, self.headers)
        self.attestor: Attestor | None = attestor or attestor_from_config(self.config.attestor, self.state / "keys", headers=self.headers)
        self.operator = OperatorSecret(self.state / "operator.json")
        _finish_interrupted_key_swap(self.state)
        self.keys: SigningKeys = load_signing_keys(self.state / "keys")
        self.root_public: ArchiveKey | None = _root_public(self.state)
        self.keylog = KeyLog(self.state / "keylog.jsonl")
        self._service_hold: ServiceHold | None = None
        self._recover_staged_keys()
        self._refuse_keys_the_log_does_not_name()
        self.accounts = Accounts(self.state / "accounts.json")
        self.ledger = Ledger(self.state / "ledger")
        self.renewals = RenewalStore(self.state / "renewals")
        self.packages = ContentStore(self.state / "store" / "packages")
        self.blobs = ContentStore(self.state / "store" / "blobs")
        self.images = ImageStore(self.state / "store" / "images")
        self.proofs = BytesFiles(self.state / "proofs")
        self.stamping = threading.Lock()                  # one thread stamps a receipt at a time (stamping.py)
        self.deposits = JsonRecords(self.state / "deposits")
        self.deposits_by_id = JsonRecords(self.state / "deposits-by-id")
        self.submissions = JsonRecords(self.state / "submissions")
        self.head_confirmations = JsonRecords(self.state / "heads-confirmed")
        self.worklog = WorkLog(self.state / "worklog")
        self._reconcile_chain_counter()
        self.recover()

    # ---- creation --------------------------------------------------------------------------------

    @classmethod
    def initialize(cls, state: Path, name: str, root: SigningPair, builds: Sequence[dict[str, Any]], *,
                   clock: Clock | None = None, pulse: PulseSource | None = None, timestamps: TimestampService | None = None,
                   pulse_config: dict[str, Any] | None = None, timestamps_config: dict[str, Any] | None = None) -> "Archive":
        """Create a state folder: keys, the first key-log entry (also the ledger's first line), the config."""
        state = Path(state)
        refuse_inside_repository(state)
        if (state / CONFIG_FILE).exists():
            raise ArchiveError(f"{state} is already an archive")
        now = (clock or SystemClock()).now()
        keys = generate_signing_keys()
        save_signing_keys(state / "keys", keys)
        config = ArchiveConfig(name, now, pulse_config or {"kind": "esplora", "base_url": "https://blockstream.info/api"},
                               timestamps_config or {"kind": "opentimestamps", "calendars": list(DEFAULT_CALENDARS),
                                                     "explorer_url": "https://blockstream.info/api"})
        write_durably(state / CONFIG_FILE, json.dumps(config.to_mapping(), indent=1).encode("utf-8"))
        _keep_root_public(state, root)
        archive = cls(state, clock=clock, pulse=pulse, timestamps=timestamps)
        archive._append_key_entry(key_entry(root, keys.public, now, builds, seed_public_key=keys.seed_public_hex,
                                            mldsa_public_key=keys.mldsa_public_hex, seed_chain_anchor=keys.seed_chain_anchor_hex))
        return archive

    # ---- the duties ------------------------------------------------------------------------------

    @property
    def name(self) -> str:
        return self.config.name

    @property
    def archive_key(self) -> ArchiveKey:
        """The signing key's public halves, Ed25519 and ML-DSA-87, as a reader pins them."""
        return self.keys.public_key_file

    @property
    def root_key(self) -> ArchiveKey | None:
        """The root's public key, when the state folder holds it (every archive created or touched
        with the root since 5 October 2026 does); both halves once the root has signed with both."""
        return self.root_public

    def trust_anchors(self) -> TrustAnchors:
        """What the archive's own checks pin: its root, so keys come from its key log (a receipt
        signed before a rotation still verifies), and its current signing key."""
        return TrustAnchors(archive_key=self.archive_key, root_key=self.root_key)

    def identity(self) -> dict[str, Any]:
        """archive_identity as every signed object carries it: the name and the signing key's id."""
        return archive_identity(self.name, self.keys.key_id)

    def protocol_context(self) -> dict[str, Any]:
        """protocol_context as every signed object carries it: the version, the schema hash (none until printed), the key id."""
        return protocol_context(constants.PROTOCOL_VERSION, constants.SCHEMA_HASH_PLACEHOLDER, self.keys.key_id)

    def deposit(self, request: DepositRequest) -> DepositOutcome:
        return deposit(self, request)

    def submit(self, request: SubmissionRequest) -> SubmissionOutcome:
        return submit(self, request)

    def deposit_image(self, uploader_secret: str, image_id: str, path: Path) -> dict[str, Any]:
        """An uploaded image archive into the store under the uploader's account and the id the
        author's capsule records (paper S2.1); the record comes back."""
        account = self.accounts.resolve(uploader_secret)
        if account is None:
            path.unlink(missing_ok=True)
            raise ImageError("the uploader secret is not one this archive knows")
        return self.images.put(path, account.pseudonym, self.clock.now(), image_id)

    def image_record(self, image_id: str) -> dict[str, Any] | None:
        return self.images.record(image_id)

    def run_pass(self) -> PassSummary:
        return run_pass(self)

    @property
    def explorer_url(self) -> str | None:
        """The block explorer this archive reads (the timestamp service's, else the pulse's); None
        for an archive on stand-in sources, which fetches no headers."""
        for config, key in ((self.config.timestamps, "explorer_url"), (self.config.pulse, "base_url")):
            if config.get("kind") != "stand-in" and config.get(key):
                return config[key]
        return None

    def bitcoin_attestor(self) -> BitcoinAttestor:
        """The archive's own Bitcoin attestor (attest.py), for the wallet commands; ArchiveError when
        the config names none."""
        if not isinstance(self.attestor, BitcoinAttestor):
            raise ArchiveError("this archive has no Bitcoin wallet; archive-service wallet enable <state> --network signet|mainnet turns "
                               "the attestor on and makes one")
        return self.attestor

    def enable_wallet(self, network: str, explorer_url: str | None = None, *, fee_target_blocks: int | None = None,
                      bump_after_seconds: int | None = None, fee_ceiling: float | None = None) -> str:
        """Turn the Bitcoin attestor on (paper S3.1, the attestation deadline): the config names the
        network, the explorer and the limits, and the wallet's key is made now under keys/, so the
        address can be printed and funded. Returns the address. The service is restarted for the
        change to take."""
        self._refuse_while_served("enable the wallet")
        limits = {k: v for k, v in (("fee_target_blocks", fee_target_blocks), ("bump_after_seconds", bump_after_seconds),
                                    ("fee_ceiling", fee_ceiling)) if v is not None}
        try:
            self.config.attestor = bitcoin_config(network, explorer_url, **limits)
        except ValueError as exc:
            raise ArchiveError(str(exc)) from exc
        write_durably(self.state / CONFIG_FILE, json.dumps(self.config.to_mapping(), indent=1).encode("utf-8"))
        self.attestor = attestor_from_config(self.config.attestor, self.state / "keys", headers=self.headers)
        return self.bitcoin_attestor().wallet.address

    def update_headers(self, limit: int | None = HEADERS_PER_ROUND, log=None, explorer_url: str | None = None) -> FetchSummary | None:
        """Extend the stored header chain from the explorer (headers.py): a timer round adds at most
        `limit` headers, `archive-service headers fetch` runs without one, and may name another
        explorer of the same interface for the one-time fetch. None on stand-in sources."""
        url = explorer_url or self.explorer_url
        if url is None:
            return None
        return fetch(self.headers, Esplora(url), limit=limit, log=log, now=self.clock.now())

    def anchor(self) -> int:
        """Sign a head over the whole ledger now and submit it for its timestamp proof, unless the
        ledger's current size already has its head. A head is never replaced: its proof needs time
        to confirm, and a proof left beside re-signed bytes would fail the reader's check. Returns
        the size of the head covering the whole ledger."""
        with self.ledger.lock:
            size = self.ledger.size
            if self.ledger.head(size) is not None:
                return size
            head = self.ledger.sign_head(self.keys, self.name, self.clock.now())
        try:
            self.ledger.store_head_proof(size, self.timestamps.stamp(sha256(enc(head.signed["statement"]))))
        except TimestampUnavailable:
            pass
        return size

    def ensure_head_covering(self, position: int) -> None:
        if self.ledger.head_covering(position) is None:
            self.anchor()

    def rotate(self, root: SigningPair, builds: Sequence[dict[str, Any]], *, oldest_readable_build: str | None = None) -> str:
        """A new signing key (both halves) with its seed key and one-way chain, opened now; the old
        key retires. Its closing entry follows once every statement signed under it has its public
        date (close_retired_keys), as the paper has it: a retiring key's interval closes no earlier
        than the latest confirmed public date of any statement signed under it, so that a calendar's
        delay never fails an honest certificate (7 December 2026: closing at the moment
        of the rotation refused every receipt whose proof confirmed later). The closing is tried at
        once, so a quiet archive closes the old key in the same breath. The new key's entry keeps
        every build the old entry recognizes, with its earliest start, and adds the ones given
        (recognize_builds says why the starts matter; the gate judges every receipt's build by the
        current entry). A key's halves never change (keys.py), so the old key closes as it was named.
        The floor on program versions at deposit (readable.py) may be set with the rotation. Returns
        the new key id."""
        self._refuse_while_served("rotate the key")
        self._touch_root(root)
        current = self.keylog.current()
        new_keys = generate_signing_keys()
        if oldest_readable_build is not None:
            self.set_oldest_readable_build(oldest_readable_build)
        self._stage_signing_keys(new_keys)                   # on disk before the entry names it: a crash loses no key
        self._append_key_entry(key_entry(root, new_keys.public, self.clock.now(), self._merged_builds(current, builds),
                                         custodians=current.custodians, seed_public_key=new_keys.seed_public_hex,
                                         mldsa_public_key=new_keys.mldsa_public_hex, seed_chain_anchor=new_keys.seed_chain_anchor_hex))
        self._finish_key_swap(new_keys)
        self.close_retired_keys(root)
        return new_keys.key_id

    def close_retired_keys(self, root: SigningPair) -> list[dict[str, Any]]:
        """The closing entry of every retiring key whose statements all have their public dates:
        valid_to is the latest of those dates or the successor's opening, whichever is later, and
        the successor is the key opened next. A key still waiting stays open, and its report says on
        what. Returns one report per retiring key, {"key_id", "closed", "valid_to", "waiting"}."""
        self._refuse_while_served("close the retiring keys")
        self._touch_root(root)
        reports = []
        for retiring in self.keylog.retiring():
            key_id = retiring["key_id"]
            successor = self.keylog.successor_of(key_id)
            waiting, latest = self.settlement(key_id)
            if waiting or successor is None:
                reports.append({"key_id": key_id, "closed": False, "valid_to": None, "waiting": waiting})
                continue
            valid_to = max(latest, successor["valid_from"])
            self._append_key_entry(key_entry(root, public_key_from_hex(retiring["public_key"]), retiring["valid_from"],
                                             retiring["recognized_builds"], valid_to=valid_to, successor_key_id=successor["key_id"],
                                             custodians=retiring.custodians, seed_public_key=retiring.seed_public_key,
                                             mldsa_public_key=retiring.mldsa_public_key, seed_chain_anchor=retiring.seed_chain_anchor))
            reports.append({"key_id": key_id, "closed": True, "valid_to": valid_to, "waiting": []})
        return reports

    def settlement(self, key_id: str) -> tuple[list[str], int]:
        """What still waits for a public date among the statements signed under a key, and the
        latest such date so far (0 when none). The dates are the ones a reader judges validity at
        (the paper, Operator change and the key log): a receipt's proof; the covering head of a
        witness or a publication line; a head's own proof."""
        heads = self.ledger.heads()
        sizes = [head.signed["statement"]["size"] for head in heads]

        def confirmed_time(head) -> int | None:
            confirmation = self.head_confirmation(head.signed["statement"]["size"])
            return None if confirmation is None else confirmation["time"]

        waiting: list[str] = []
        latest = 0
        for entry in self.ledger.entries():
            if entry.kind == "K":
                continue                                        # signed by the root, not by a signing key
            document = self.ledger.document(entry.document_hash)
            if self._signer_of(document, entry.time) != key_id:
                continue
            if entry.kind == "D":
                record = self.deposits.get(entry.document_hash)
                if record is None or not records.proof_confirmed(record):
                    status = "missing" if record is None else record["proof"]["status"]
                    waiting.append(f"receipt {entry.document_hash[:8]}… (ledger line {entry.index}): its proof is {status}")
                else:
                    latest = max(latest, record["proof"]["confirmed_time"])
                continue
            after = bisect.bisect_right(sizes, entry.index)      # the first head whose size exceeds the position
            head = heads[after] if after < len(heads) else None
            time = None if head is None else confirmed_time(head)
            if time is None:
                waiting.append(f"ledger line {entry.index} ({entry.kind}): its covering head "
                               + ("is not signed yet" if head is None else "has no confirmed proof yet"))
            else:
                latest = max(latest, time)
        for head in heads:
            if head.signed["statement"]["protocol_context"]["key_id"] != key_id:
                continue
            time = confirmed_time(head)
            if time is None:
                waiting.append(f"head {head.signed['statement']['size']}: no confirmed proof yet")
            else:
                latest = max(latest, time)
        return waiting, latest

    def _signer_of(self, document: dict[str, Any], at: int) -> str | None:
        """The key id a ledger document was signed under: the one its statement names, or, for a
        publication line, which names none, the key in force when the line was appended."""
        key_id = document["statement"].get("protocol_context", {}).get("key_id")
        if key_id is not None:
            return key_id
        opened = [e for e in self.keylog.latest_entries().values() if e["valid_from"] <= at]
        return max(opened, key=lambda e: e["valid_from"])["key_id"] if opened else None

    def set_oldest_readable_build(self, version: str) -> None:
        """The floor on the certify program's version at deposit (readable.py), kept in the config."""
        self._refuse_while_served("set the oldest readable build")
        version = version.strip()
        if not re.match(r"\d", version):
            raise ArchiveError(f"{version!r} is not a version like 0.3.0")
        version_key(version)
        self.config.oldest_readable_build = version
        write_durably(self.state / CONFIG_FILE, json.dumps(self.config.to_mapping(), indent=1).encode("utf-8"))

    def set_ceilings(self, size_bytes: int | None = None, entries: int | None = None, blob_bytes: int | None = None) -> Ceilings:
        """This archive's ceilings (rulebook.ceilings), each given one replacing the one in force,
        kept in the config; the service publishes them, writes them into every receipt it issues
        from its next start, and refuses at the door what is above them."""
        self._refuse_while_served("change the ceilings")
        current = self.config.ceilings
        try:
            ceilings = Ceilings.from_mapping({"size_bytes": current.size_bytes if size_bytes is None else size_bytes,
                                              "entries": current.entries if entries is None else entries,
                                              "blob_bytes": current.blob_bytes if blob_bytes is None else blob_bytes})
        except CeilingsError as exc:
            raise ArchiveError(str(exc)) from exc
        self.config.ceilings = ceilings
        write_durably(self.state / CONFIG_FILE, json.dumps(self.config.to_mapping(), indent=1).encode("utf-8"))
        return ceilings

    # ---- renewal under a successor hash function (renewal.py) ------------------------------------------

    def renew(self, hash_name: str | None = None) -> dict[str, Any]:
        """A renewal now, by hand: it appends to the ledger, so the service must be stopped (its
        own renewals, on the interval in the settings, come from its later pass)."""
        self._refuse_while_served("renew")
        try:
            return renew(self, hash_name)
        except RenewalError as exc:
            raise ArchiveError(str(exc)) from exc

    def set_renewal(self, *, hash_name: str | None = None, interval_seconds: int | None = None) -> dict[str, Any]:
        """The successor function and the interval, each given one replacing the one in force, kept
        in the config; the service reads them at its next start."""
        settings = dict(self.config.renewal)
        if hash_name is not None:
            settings["hash"] = hash_name
        if interval_seconds is not None:
            settings["interval_seconds"] = interval_seconds
        try:
            self.config.renewal = checked_renewal_settings(settings)
        except RenewalError as exc:
            raise ArchiveError(str(exc)) from exc
        write_durably(self.state / CONFIG_FILE, json.dumps(self.config.to_mapping(), indent=1).encode("utf-8"))
        return self.config.renewal

    def renewal_status(self) -> dict[str, Any]:
        return renewal_status(self)

    def _merged_builds(self, current: KeyLogEntry, builds: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        """Every build the current entry recognizes, with its interval, and the ones given added: a
        build named again takes a new end only when one is given, and every build has the earliest
        start any entry ever gave it (recognize_builds says why)."""
        merged = {(b["v_tool"], b["h_tool"]): dict(b) for b in current["recognized_builds"]}
        for build in builds:
            pair = (build["v_tool"], build["h_tool"])
            previous = merged.get(pair, {})
            merged[pair] = {**build, "recognized_to": build.get("recognized_to") if build.get("recognized_to") is not None else previous.get("recognized_to")}
        for pair, build in merged.items():
            build["recognized_from"] = self._earliest_recognition(pair, build["recognized_from"])
        return list(merged.values())

    def recognize_builds(self, root: SigningPair, builds: Sequence[dict[str, Any]]) -> None:
        """Recognize more builds: a fresh entry for the current key that keeps every build the
        current entry recognizes, with its interval, and adds the new ones. Every build, named again
        or merely kept, has the earliest start any entry of the key log ever gave it, and a build
        named again takes a new end only when one is given: the deployment names the installed build
        on every run, and a new start made every receipt issued since the earlier start unrecognized
        at its time, so the gate refused the certificate (finding 6.5a; 2026-10-20); the
        next entry written for any reason puts such a start back (2026-10-21). Receipts issued under an
        earlier build stay recognized at their time. Nothing is appended when nothing changes. The
        key's halves and its chain anchor stay as the log names them (keys.py says why)."""
        self._refuse_while_served("recognize builds")
        self._touch_root(root)
        current = self.keylog.current()
        kept = self._merged_builds(current, builds)
        if kept == [dict(b) for b in current["recognized_builds"]]:
            return
        self._append_key_entry(key_entry(root, self.keys.public, current["valid_from"], kept, custodians=current.custodians,
                                         seed_public_key=self.keys.seed_public_hex, mldsa_public_key=current.mldsa_public_key,
                                         seed_chain_anchor=current.seed_chain_anchor))

    def _earliest_recognition(self, pair: tuple[str, str], since: int) -> int:
        """The earliest start any entry of the key log gave this build, or `since` when none did."""
        starts = [b["recognized_from"] for entry in self.keylog.entries() for b in entry.statement.get("recognized_builds", [])
                  if (b["v_tool"], b["h_tool"]) == pair]
        return min([since, *starts])

    def recognize_custodians(self, root: SigningPair, custodians: Sequence[dict[str, Any]]) -> None:
        """Recognize secure facilities whose custodian statements the archive accepts (paper S3.5,
        S8): a fresh entry for the current key with the builds kept and the custodians added (one
        named again by key id takes the new interval)."""
        self._refuse_while_served("recognize a custodian")
        self._touch_root(root)
        current = self.keylog.current()
        named = {c["key_id"] for c in custodians}
        kept = [c for c in current.custodians if c["key_id"] not in named]
        self._append_key_entry(key_entry(root, self.keys.public, current["valid_from"], current["recognized_builds"],
                                         custodians=[*kept, *custodians], seed_public_key=self.keys.seed_public_hex,
                                         mldsa_public_key=current.mldsa_public_key, seed_chain_anchor=current.seed_chain_anchor))

    def custodian_key_for(self, key_id: str, at: int) -> str | None:
        """The Ed25519 public key (hex) of the recognized custodian with this key id, when recognized at `at`."""
        current = self.keylog.current()
        return current.custodian_key(key_id) if current.custodian_recognized_at(key_id, at) else None

    def custodian_keys_for(self, key_id: str, at: int) -> tuple[str, str] | None:
        """The recognized custodian's Ed25519 key and its ML-DSA-87 key, when recognized at `at`."""
        current = self.keylog.current()
        return current.custodian_keys(key_id) if current.custodian_recognized_at(key_id, at) else None

    def authorize(self, secret: str | None, receipt_hash: str, pseudonym: str) -> dict[str, Any]:
        """The depositing account lets another account submit the certificate for this receipt
        (paper S8, "After the certified run"): a coauthor's, or a reader's who certifies public bytes."""
        account = self.accounts.resolve(secret)
        if account is None:
            raise AuthorizationRefused("the uploader secret is not one this archive knows")
        record = self.deposits.get(receipt_hash)
        if record is None or not record["durable"]:
            raise AuthorizationRefused("no such receipt")
        if record["uploader"] != account.pseudonym:
            raise AuthorizationRefused("only the account that deposited the files may authorize another to submit")
        if not self.accounts.has(pseudonym):
            raise AuthorizationRefused(f"no account has the pseudonym {pseudonym!r}")
        if pseudonym not in record["authorized"]:
            record["authorized"].append(pseudonym)
            self.deposits.put(receipt_hash, record)
        return {"receipt_hash": receipt_hash, "authorized": list(record["authorized"])}

    def create_account_as_operator(self, secret: str | None, pseudonym: str, identity_assurance: str) -> str:
        """An operator's action over the interface: a new uploader account; returns its secret."""
        if not self.operator.check(secret):
            raise OperatorRefused("this action needs the operator's secret (archive-service operator-secret)")
        return self.accounts.create(pseudonym, identity_assurance)

    def publish_as_operator(self, secret: str | None, certificate_hash: str, field_contents: dict[str, Any]) -> int:
        """An operator's action over the interface: the publication line for a certificate."""
        if not self.operator.check(secret):
            raise OperatorRefused("this action needs the operator's secret (archive-service operator-secret)")
        return self.publish(certificate_hash, field_contents)

    def counters(self, receipt_hash: str) -> dict[str, Any] | None:
        """The landing page's counts (paper S8, "Landing-page counters"), read off this archive's
        records for the deposit's uploader: deposits naming the same predecessor; receipts never
        followed by a witness; receipts the archive superseded for cause; witnessed certificates
        never followed by a publication entry. Across all uploaders: receipts sharing this deposit's
        bytes or any of its group hashes (an empty group's hash, shared by every deposit without
        such files, is not counted). And the days between this deposit and its predecessor. Counts
        are read against an author's total, never as a verdict."""
        record = self.deposits.get(receipt_hash)
        if record is None:
            return None
        uploader, predecessor = record["uploader"], record.get("predecessor")
        mine = [d for d in self._all_deposits() if d["uploader"] == uploader]
        own_hashes = set(record["receipt"]["statement"]["group_hashes"]) - {EMPTY_GROUP_HASH}
        sharing = [d for d in self._all_deposits()
                   if d["receipt_hash"] != receipt_hash and d["id"] != record["id"]
                   and (d["package_hash"] == record["package_hash"] or own_hashes & set(d["receipt"]["statement"]["group_hashes"]))]
        earlier = [d for d in self.deposits_with_id(predecessor)] if predecessor else []
        days = (min((record["arrival_unix"] - d["arrival_unix"]) for d in earlier) // 86_400) if earlier else None
        return {
            "uploader": uploader,
            "deposits_with_this_predecessor": sum(1 for d in mine if d.get("predecessor") == predecessor and predecessor is not None),
            "receipts_without_witness": sum(1 for d in mine if not self._witnessed(d)),
            "receipts_superseded_for_cause": sum(1 for d in mine if d.get("superseded_by")),
            "witnessed_without_publication": sum(1 for d in mine if self._witnessed(d) and not self._published(d)),
            "receipts_sharing_bytes_or_a_group": len({d["id"] for d in sharing}),
            "days_since_predecessor": days,
        }

    def _all_deposits(self) -> list[dict[str, Any]]:
        return [self.deposits.get(h) for h in self.deposits.keys()]

    def _witnessed(self, deposit: dict[str, Any]) -> bool:
        submission = self.submissions.get(deposit["certificate_hash"]) if deposit.get("certificate_hash") else None
        return submission is not None and submission["state"] in (records.SEALED, records.CONFIRMED)

    def _published(self, deposit: dict[str, Any]) -> bool:
        submission = self.submissions.get(deposit["certificate_hash"]) if deposit.get("certificate_hash") else None
        return submission is not None and submission.get("publication") is not None

    def note_access_request(self, receipt_hash: str, text: str | None) -> None:
        """Where a reader asks for access to a restricted deposit's files (the connector knows: the
        dataset's page); written into the public bundle's access note."""
        deposit = self.deposits.get(receipt_hash)
        if deposit is None:
            raise ArchiveError("no deposit with that receipt hash")
        deposit["access_request"] = text
        self.deposits.put(receipt_hash, deposit)
        submission = self.submissions.get(deposit["certificate_hash"]) if deposit.get("certificate_hash") else None
        if submission is not None and submission.get("ledger_position") is not None:
            write_submission_bundle(self, deposit, submission)

    def publish(self, certificate_hash: str, field_contents: dict[str, Any]) -> int:
        """Append the publication line (kind P) when the connector reports that a version carrying
        the certification field was published; its document is the field's contents, signed
        under statement type publication (paper Appendix B). Returns the line's position."""
        submission = self.submissions.get(certificate_hash)
        if submission is None or submission["state"] not in (records.SEALED, records.CONFIRMED):
            raise ArchiveError("only a sealed or confirmed certificate can be published")
        statement = {"statement_type": "publication", "certificate_hash": certificate_hash, "field": field_contents}
        signed = self.keys.sign(statement)
        with self.ledger.lock:
            appended = self.ledger.append("P", signed, self.clock.now())
        submission["publication"] = {"ledger_position": appended.entry.index, "document_hash": appended.document_hash}
        self.submissions.put(certificate_hash, submission)
        return appended.entry.index

    def snapshot(self) -> dict[str, Any]:
        """The signed ledger snapshot (ledger-snapshot.json): every line with its document, every
        head with its proof, and the key log, as {"statement", "signatures"}."""
        snapshot = LedgerSnapshot.build(archive_identity=self.identity(), protocol_context=self.protocol_context(), time=self.clock.now(),
                                        keylog=[entry.to_mapping() for entry in self.keylog.entries()], **self.ledger.snapshot_contents())
        return self.keys.sign(dict(snapshot.mapping)).to_mapping()

    # ---- reads -----------------------------------------------------------------------------------

    def find_deposit(self, deposit_id: str, predecessor: str | None) -> dict[str, Any] | None:
        index = self.deposits_by_id.get(deposit_id) or {}
        receipt_hash = index.get(_predecessor_key(predecessor))
        return self.deposits.get(receipt_hash) if receipt_hash else None

    def deposits_with_id(self, deposit_id: str) -> list[dict[str, Any]]:
        index = self.deposits_by_id.get(deposit_id) or {}
        return [self.deposits.get(h) for h in index.values() if self.deposits.exists(h)]

    def index_deposit(self, deposit_id: str, predecessor: str | None, receipt_hash: str) -> None:
        index = self.deposits_by_id.get(deposit_id) or {}
        index[_predecessor_key(predecessor)] = receipt_hash
        self.deposits_by_id.put(deposit_id, index)

    def receipt(self, receipt_hash: str) -> dict[str, Any] | None:
        record = self.deposits.get(receipt_hash)
        if record is None or not record["durable"]:
            return None
        proof = self.proofs.get(f"receipt-{receipt_hash}.ots")
        return {"receipt": record["receipt"], "receipt_hash": receipt_hash, "proof": proof, "proof_status": record["proof"]}

    def submission_state(self, certificate_hash: str) -> dict[str, Any] | None:
        record = self.submissions.get(certificate_hash)
        if record is None:
            return None
        return {key: record[key] for key in ("certificate_hash", "state", "refusal", "failed_parts", "exception_mark", "proof", "ledger_position")}

    def bundle(self, certificate_hash: str) -> BundleParts | None:
        submission = self.submissions.get(certificate_hash)
        if submission is None or submission["state"] in (records.SUBMITTED, records.REFUSED):
            return None
        return bundle_parts(self, self.deposits.get(submission["receipt_hash"]), submission)

    def sealed_without_bundle(self, certificate_hash: str) -> bool:
        """A certificate past the gate whose bundle is not on disk yet: it is being written, or
        waits for the next pass to write it (2026-10-21: a 404 for minutes after the seal)."""
        submission = self.submissions.get(certificate_hash)
        return submission is not None and submission["state"] not in (records.SUBMITTED, records.REFUSED)

    def bundle_zip_file(self, certificate_hash: str) -> Path | None:
        """The complete zip of a certificate's bundle, as the file the interface streams, written
        when the pass removed it or the bundle predates the zips. None when there is no bundle."""
        return zip_for_serving(self, certificate_hash)

    def bundle_zip(self, certificate_hash: str) -> bytes | None:
        path = self.bundle_zip_file(certificate_hash)
        return path.read_bytes() if path is not None else None

    def head_confirmation(self, size: int) -> dict[str, Any] | None:
        return self.head_confirmations.get(str(size))

    def record_head_confirmation(self, size: int, height: int, time: int) -> None:
        self.head_confirmations.put(str(size), {"height": height, "time": time})

    # ---- crash recovery ----------------------------------------------------------------------------

    def recover(self) -> list[str]:
        """Finish what was completed, discard what was not (paper Appendix B, "Crash recovery")."""
        actions = []
        for note in self.worklog.pending():
            if note.kind == "deposit":
                actions.append(self._recover_deposit(note.details))
            elif note.kind == "reissue":
                actions.append(self._recover_reissue(note.details))
            elif note.kind == "seal":
                actions.append(self._recover_seal(note.details))
            self.worklog.finish(note.note_id)
        actions.extend(self.renewals.recover(self.ledger))
        return actions

    def _recover_deposit(self, details: dict[str, Any]) -> str:
        receipt_hash = details["receipt_hash"]
        record = self.deposits.get(receipt_hash)
        if self.ledger.has_document(receipt_hash):
            if record is not None and not record["durable"]:
                record["durable"] = True
                self.deposits.put(receipt_hash, record)
            return f"finished the deposit {receipt_hash[:8]}… whose ledger line was durable"
        if record is not None:
            (self.deposits.folder / f"{receipt_hash}.json").unlink(missing_ok=True)
            index = self.deposits_by_id.get(details["id"]) or {}
            index.pop(_predecessor_key(details.get("predecessor")), None)
            self.deposits_by_id.put(details["id"], index)
        return f"discarded the unfinished deposit {receipt_hash[:8]}… (no ledger line)"

    def _recover_reissue(self, details: dict[str, Any]) -> str:
        """A reissue is a deposit of a replacement receipt; when its line was durable, the dead
        receipt is marked superseded as well, in case the crash came between the two records."""
        action = self._recover_deposit(details)
        if self.ledger.has_document(details["receipt_hash"]):
            dead = self.deposits.get(details["supersedes"])
            if dead is not None and not dead.get("superseded_by"):
                dead["superseded_by"] = details["receipt_hash"]
                dead["superseded_cause"] = details.get("cause")
                self.deposits.put(details["supersedes"], dead)
        return action.replace("the deposit", "the reissue")

    def _recover_seal(self, details: dict[str, Any]) -> str:
        certificate_hash = details["certificate_hash"]
        submission = self.submissions.get(certificate_hash)
        if submission is None:
            return f"nothing to recover for {certificate_hash[:8]}…"
        if self.ledger.has_document(details["witness_hash"]):
            return f"the seal of {certificate_hash[:8]}… was durable"
        submission.update({"witness": None, "witness_hash": None, "ledger_position": None, "state": records.SUBMITTED, "sealed_at": None})
        self.submissions.put(certificate_hash, submission)
        return f"unwound the unfinished seal of {certificate_hash[:8]}…; the submission waits for the next pass"

    # ---- keys ----------------------------------------------------------------------------------------

    def _touch_root(self, root: SigningPair) -> None:
        """Whenever the root is in hand, keep its public halves in the state folder. An archive keeps
        one root for its life: another root key is refused (it would split the key log between two
        roots and overwrite the public key file readers pin), and so is the same Ed25519 key with an
        ML-DSA-87 half added, dropped or exchanged, because the entries the root signed earlier carry
        no signature under that half and would fail under the root's new public key file (4 December
        2026; the one-root rule 8 December 2026)."""
        known = self.root_public
        if known is not None and known.key_id != root.key_id:
            raise ArchiveError(f"the root key given ({root.key_id[:8]}…) is not this archive's root ({known.key_id[:8]}…); an archive "
                               "keeps one root for its life, and a new root is a new archive")
        if known is not None and known.mldsa_public_hex != root.mldsa_public_hex:
            raise ArchiveError("the root's ML-DSA-87 half is not the one this archive knows for that root key; a root's halves "
                               "never change (a root with both halves is a new root, for a new archive)")
        _keep_root_public(self.state, root)
        self.root_public = root.public

    def _refuse_keys_the_log_does_not_name(self) -> None:
        """The keys folder and the key log must agree on the signing key's halves and its chain: the
        ML-DSA-87 public key and the chain anchor the key's latest entry names are the ones whose
        private halves the folder holds. A folder whose ML-DSA-87 or chain
        file went missing or was exchanged (a restore, a copied state folder, a bad deploy) would
        otherwise sign with a key the log does not name, or hand out links that reach no anchor, and
        every document it issued would fail at the gate and under every reader's check."""
        if not self.keylog.entries():
            return                                      # a state folder being initialized: its first entry comes next
        named = self.keylog.current()
        if named["key_id"] != self.keys.key_id:
            raise ArchiveError(f"the keys folder holds the signing key {self.keys.key_id[:8]}…, but the key log's key in force is "
                               f"{named['key_id'][:8]}…: a keys folder from another archive or from an older copy; restore the keys "
                               "folder as it was")
        spell = lambda value: "none" if value is None else value[:16] + "…"
        disagreements = [f"the {what}: the log names {spell(logged)}, the folder holds {spell(held)}"
                         for what, logged, held in (("ML-DSA-87 half", named.mldsa_public_key, self.keys.mldsa_public_hex),
                                                    ("one-way chain anchor", named.seed_chain_anchor, self.keys.seed_chain_anchor_hex))
                         if logged != held]
        if disagreements:
            raise ArchiveError(f"the keys folder and the key log disagree on the signing key {self.keys.key_id[:8]}…; "
                               + "; ".join(disagreements) + "; restore the keys folder as it was")

    def _reconcile_chain_counter(self) -> None:
        """The chain's counter against the receipts issued under the signing key (7 December
        2026): a counter behind them, as a keys folder restored from an older copy has,
        would hand a link out twice, which no reader's check notices, so the service refuses to
        start and says what to write; a missing counter is set from the receipts; a counter ahead
        of them is a skipped link, which is allowed (seedchain.py). A whole state folder restored
        from an older copy is beyond this check, as its ledger would show against the published
        heads."""
        chain = self.keys.seed_chain
        if chain is None:
            return
        highest = self._highest_chain_index(self.keys.key_id)
        if chain.next_index is None:
            chain.set_next_index(highest + 1)
        elif chain.next_index <= highest:
            raise ArchiveError(f"the one-way chain's counter says link {chain.next_index} is next, but the receipts issued under the signing "
                               f"key {self.keys.key_id[:8]}… already carry link {highest}: a keys folder restored from an older copy would "
                               f"hand a link out twice; write {highest + 1} into keys/{COUNTER_FILE} and start again")

    def _highest_chain_index(self, key_id: str) -> int:
        highest = 0
        for receipt_hash in self.deposits.keys():
            statement = (self.deposits.get(receipt_hash) or {}).get("receipt", {}).get("statement", {})
            if statement.get("protocol_context", {}).get("key_id") == key_id and statement.get("chain_index") is not None:
                highest = max(highest, statement["chain_index"])
        return highest

    def _append_key_entry(self, entry: SignedStatement) -> None:
        with self.ledger.lock:
            self.keylog.append(entry)
            self.ledger.append("K", entry, self.clock.now())

    def _stage_signing_keys(self, new_keys: SigningKeys) -> None:
        """A rotation's new keys saved under keys-next before their entry is appended (7 December
        2026: appending first left a log naming a key that existed only in memory)."""
        staging = self.state / STAGED_KEYS_FOLDER
        if staging.exists():
            shutil.rmtree(staging)                      # left by a rotation that crashed before its entry: that key never entered the log
        save_signing_keys(staging, new_keys)

    def _finish_key_swap(self, new_keys: SigningKeys) -> None:
        """The old keys folder retired under its key id, the staged folder made the keys folder."""
        retired = self.state / "keys-retired" / self.keys.key_id
        retired.parent.mkdir(exist_ok=True)
        (self.state / "keys").rename(retired)
        (self.state / STAGED_KEYS_FOLDER).rename(self.state / "keys")
        if new_keys.seed_chain is not None:
            new_keys.seed_chain.folder = self.state / "keys"
        self.keys = new_keys

    def _recover_staged_keys(self) -> None:
        """A staged keys folder at start: the swap is finished when the log's key in force is the
        staged key (the crash came between the entry and the swap), and the folder is discarded
        when the log never named it (the crash came before the entry)."""
        staging = self.state / STAGED_KEYS_FOLDER
        if not staging.exists():
            return
        staged = load_signing_keys(staging)
        if self.keylog.entries() and self.keylog.current()["key_id"] == staged.key_id:
            self._finish_key_swap(staged)
        else:
            shutil.rmtree(staging)

    def hold_as_service(self) -> ServiceHold:
        """The lock a serving process takes on the state folder; release() or the process's end lets it go."""
        self._service_hold = ServiceHold(self.state / SERVICE_LOCK_FILE)
        return self._service_hold

    def _refuse_while_served(self, action: str) -> None:
        """The operator's changes to the keys and the key log need the service stopped (ServiceHold)."""
        path = self.state / SERVICE_LOCK_FILE
        if self._service_hold is not None or not path.exists():
            return
        with open(path) as handle:
            try:
                try_lock(handle)
            except OSError as exc:
                raise ArchiveError(f"the service is running on this state folder ({_lock_holder(path)}); stop it before you {action}, "
                                   "and start it again after") from exc
            unlock(handle)


def _predecessor_key(predecessor: str | None) -> str:
    return predecessor or "none"


def stand_in_configs(now: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """Configuration for an archive that touches no live source: a fixed pulse and a timestamp
    service whose proofs stay pending. For local trials only, never for a real archive."""
    pulse = {"kind": "stand-in", "height": 967460, "block_hash": "000000000000000000005ef11116bd76077ee18aaee4908f2856da87df59e74a",
             "block_time": now - 3600, "tip_height": 967465}
    return pulse, {"kind": "stand-in"}


def _pulse_from_config(config: dict[str, Any], headers: HeaderStore | None = None) -> PulseSource:
    kind = config.get("kind")
    if kind == "esplora":
        return EsploraPulse(config.get("base_url", "https://blockstream.info/api"), headers=headers)
    if kind == "stand-in":
        return StandInPulse(PulseReading(config["height"], config["block_hash"], config["block_time"], config["tip_height"]))
    raise ArchiveError(f"unknown pulse source kind {kind!r}")


def _timestamps_from_config(config: dict[str, Any], headers: HeaderStore | None = None) -> TimestampService:
    kind = config.get("kind")
    if kind == "opentimestamps":
        return OpenTimestampsService(tuple(config.get("calendars", DEFAULT_CALENDARS)), config.get("explorer_url", "https://blockstream.info/api"),
                                     headers=headers)
    if kind == "stand-in":
        return StandInTimestamps()
    raise ArchiveError(f"unknown timestamp service kind {kind!r}")


def _keep_root_public(state: Path, root: SigningPair) -> None:
    write_durably(state / ROOT_PUBLIC_FILE, root.public.pem)


def _root_public(state: Path) -> ArchiveKey | None:
    path = state / ROOT_PUBLIC_FILE
    return ArchiveKey.from_pem(path.read_bytes()) if path.is_file() else None
