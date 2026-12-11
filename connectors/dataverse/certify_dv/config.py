"""Settings for certify-dv, kept in one JSON file that can be edited by hand."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from certify_shared.mailer import SmtpMailer
from certify_shared.notices import Contacts


@dataclass
class Config:
    # The Dataverse installation this service works for, e.g. "https://demo.dataverse.org".
    dataverse_url: str = "http://localhost:8080"
    # How people (authors, testers) reach the Dataverse web pages, when that differs from
    # dataverse_url (the service talks to "localhost" but people come over a private network).
    # Used only for the links this service shows. Empty means "same as dataverse_url".
    dataverse_public_url: str | None = None
    # How the author's program and web browsers reach this service, e.g. "http://127.0.0.1:8900".
    public_url: str = "http://127.0.0.1:8900"
    # How the Dataverse server itself reaches this service for the publish check, when that
    # differs from public_url (Dataverse in a container on the same machine sees the host as
    # "host.docker.internal" or a gateway address). Empty means "same as public_url".
    service_url_for_dataverse: str | None = None
    # Folder where this service keeps its own records (registrations, deposits, event log).
    state_dir: str = "state/certify-dv"
    # The archive this service runs inside its own process (package archive_service): its name as
    # the receipts spell it, its state folder (keys, ledger, stores), and the folder of the root
    # key pair that signs the key log. `init-archive` makes both; move the root key's private half
    # offline afterwards.
    archive_name: str = "Replication certification archive (test)"
    archive_state_dir: str = "state/archive"
    root_key_dir: str = "state/archive-root-key"
    # The certificate-software builds the archive recognizes, as [version, hash] pairs. Empty
    # means: at init-archive, the build of the author's program installed beside this service.
    recognized_builds: list[list[str]] = field(default_factory=list)
    # Touch no live source (a fixed Bitcoin block, timestamp proofs that stay pending): for local
    # trials and tests only, never for a real archive.
    stand_in_sources: bool = False
    # An Esplora-style block explorer for the public random value; empty means blockstream.info.
    pulse_url: str | None = None
    # How often the connector's own process runs the archive's later pass, signs a ledger head, and
    # extends the archive's stored chain of Bitcoin block headers (a few thousand headers a round; the
    # one-time fetch is `archive-service headers fetch`).
    pass_interval_seconds: int = 300
    anchor_interval_seconds: int = 3600
    headers_interval_seconds: int = 600
    host: str = "127.0.0.1"
    port: int = 8900
    # Name of the metadata block that holds the certificate fields.
    metadata_block: str = "certification"
    # Where the certificate is recorded on the dataset.
    #   "block":    the fields of the protected block above (the block must be installed).
    #   "standard": fields every Dataverse already has (an "Other Identifier" entry and a
    #               paragraph in "Notes"), plus a replication-certificate.json file in the draft.
    #               For installations without the block, such as demo.dataverse.org.
    #   "auto":     ask the installation once whether the block exists and choose accordingly.
    certificate_fields_mode: str = "auto"
    # If the block is protected as a system block, the key Dataverse expects in the
    # "mdkey.<block>" header of every request that writes to it.
    system_metadata_key: str | None = None
    # A Dataverse API token for the service's own account. Used to read drafts at
    # publish time and to write certificate fields. If absent, the author's stored
    # token is used instead.
    service_api_token: str | None = None
    # File name given to the packed replication dataset inside the draft dataset.
    package_filename: str = "replication-package.pack"
    # Show the author's files beside the packed file (loose_files.py, 2026-10-29): at deposit, each
    # file of the packed replication dataset is also put into the draft as an ordinary file in its
    # folder, for reading, when the package has at most show_files_max_count files (hidden entries,
    # whose name starts with a dot, are not shown) and at most show_files_max_bytes bytes in all.
    # The publish check then refuses a version that shows other bytes at one of those places. The
    # packed file stays the certified copy either way.
    show_files: bool = True
    show_files_max_count: int = 400
    show_files_max_bytes: int = 1_000_000_000
    # The most bytes one request may carry (the deposit and the submission travel as JSON with the
    # bytes encoded, about 1.35 times their size). The default admits a packed replication dataset
    # of one gigabyte, the former protocol ceiling (the archive's own size ceiling since 8 December 2026,
    # published at /health beside this cap); a small server sets less, and an oversize request is refused
    # with a plain answer instead of exhausting the machine's memory (16 October 2026).
    max_request_bytes: int = 1_500_000_000
    # File name of the held salt file a deposit with held files carries (paper S3.5): stored in the
    # draft as a restricted file, so a reader who holds the same data can check the held declaration.
    held_salt_filename: str = "held-salt.bin"
    # After POST /publish, how often and for how long the service itself watches Dataverse for the
    # released version, to record the archive's publication line where the installation runs no
    # post-publish workflow (where one runs, it records first; the line is recorded once either way).
    release_poll_seconds: float = 3.0
    release_watch_seconds: int = 900
    # Where the installation runs no post-publish workflow and the author pressed Dataverse's own
    # Publish button, nobody tells the service at all: each pass looks at a few datasets that have
    # a sealed certificate and no recorded publication (at most release_check_batch of them, each
    # at most once every release_check_seconds) and records the publication line of a released
    # version it finds there (releases.py, 2026-10-29). A released version is public to read.
    release_check_seconds: int = 3600
    release_check_batch: int = 25
    # File name of a restricted deposit's evidence (transcripts, written files, manifests) in the
    # draft, kept as one packed file under restricted access beside the packed replication dataset
    # (paper S3.5); the author's program's `rulebook unpack` opens it.
    evidence_filename: str = "replication-certificate-evidence.pack"
    # What the publish check answers for a dataset that never registered with this service and
    # carries no certificate fields: "ok" (published without a certificate; the paper constrains
    # only versions that link a certificate) or "fail" (every publication in the installation
    # needs a certificate).
    gate_unregistered: str = "ok"
    # The operator's secret for this service's own operator actions (/admin/*, /events): required as
    # "Authorization: Bearer <secret>"; unset, those routes refuse. Keep it in this file only.
    operator_secret: str | None = None
    # The dataset (its persistent identifier) in which this service deposits the archive's signed
    # ledger snapshot once a day as a new file and version, and the root's public key once (paper S8,
    # "Ledger, proofs, and snapshots"); needs service_api_token. Unset means no snapshot deposits.
    snapshot_dataset_pid: str | None = None
    snapshot_interval_seconds: int = 86_400
    # Optional PEM bundle for when Python cannot see the computer's own root certificates.
    ca_file: str | None = None
    # Seconds to wait before answering Dataverse's publish check, and how many times
    # to retry delivering the answer.
    gate_callback_delay_seconds: float = 1.0
    gate_callback_retries: int = 6
    # The mail server for the notices to authors (the seal, a failed later check), sent to the
    # address of the author's Dataverse account. No host means no notices. The password is a
    # secret: it belongs in this file only, which must be readable by the service's account alone.
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    # Where an author turns with a question (1 October 2026: an email must have no dead
    # end). Every notice names these, and replies to a notice go to the software contact, so the
    # sending account only sends and no one has to watch its mailbox. Empty means the line is left out.
    contact_software: str | None = None      # questions about certification or a notice: an address people read
    contact_dataverse: str | None = None     # questions about the dataset or the account: the installation's support address or page
    website_url: str | None = None           # how certification works: the project's website

    def mailer(self) -> SmtpMailer | None:
        """The mail sender the settings describe; None without a mail server, and then no notice is sent."""
        if not self.smtp_host or not self.smtp_from:
            return None
        return SmtpMailer(self.smtp_host, self.smtp_port, self.smtp_from, self.smtp_user, self.smtp_password, reply_to=self.contact_software)

    def contacts(self) -> Contacts:
        return Contacts(self.contact_software, self.contact_dataverse, self.website_url)

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown settings in {path}: {sorted(unknown)}")
        cfg = cls(**data)
        cfg.resolve_paths(path.resolve().parent)
        return cfg

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(asdict(self), indent=2) + "\n", encoding="utf-8")

    def resolve_paths(self, base: Path) -> None:
        """Relative folders in the file are taken relative to the file's own folder."""
        for name in ("state_dir", "archive_state_dir", "root_key_dir", "ca_file"):
            value = getattr(self, name)
            if value and not Path(value).is_absolute():
                setattr(self, name, str((base / value).resolve()))
