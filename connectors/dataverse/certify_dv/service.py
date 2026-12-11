"""The certify-dv service: the archive's interface with the Dataverse work around it, the two
workflow answers, and the reads.

    author's program (certify) ---> certify-dv ---> archive service, in this process:
                                       |            receipt and seed, gate and witness, ledger, publication line
                                       +---> Dataverse draft: the packed file, the certificate fields

    Dataverse (before publishing) ---> /gate      ---> "OK ..." or "FAIL: ..." on Dataverse's workflow endpoint
    Dataverse (after publishing)  ---> /published ---> the archive appends the publication line

The bodies of /deposit and /submit are the archive's own (archive_service.interface); the
answers are the archive's with a "dataverse" part added. The fields are the FieldWriter's, the
two verdicts the Verdicts', the author's account the Uploaders'.
"""
from __future__ import annotations

import base64
import hmac
import json
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

from archive_service import records
from archive_service.interface import Read, deposit_answer, deposit_request, image_answer, public_read, submission_answer, submission_request
from archive_service.later_pass import PassSummary
from archive_service.service import Archive
from archive_service.timers import Repeating
from certify_shared.citation import Citation
from certify_shared.lookups import archive_state
from certify_shared.mailer import Mailer
from certify_shared.notices import Notices
from certify_shared.store import Store, secret_hash
from certify_shared.uploaders import Uploaders
from certify_shared.watcher import Watcher
from rulebook import constants
from rulebook.closure_report import disclosure
from rulebook.pack import PackError, unpack
from rulebook.hashing import sha256_hex

from . import __version__
from .access import DatasetAccess
from .certificate_fields import title_of
from .citation import compose
from .config import Config
from .confidential import access_request_note, evidence_pack, terms_of_access
from .limits import package_megabytes
from .lookup import Lookup
from .dataverse import DataverseClient, DataverseError, dataset_page_url, dataset_pid
from .descriptions import package_description, shown_description
from .errors import ServiceError
from .fields_writer import FieldWriter
from .file_roles import roles_of
from .files_page import FilesPage
from .handler import start_server
from .intake import button_route_form
from .lookups import file_sha256
from .file_roles import Role
from .loose_files import Entry, Limits, content_type, folders_used, plan, record as shown_record
from .pages import tool_page
from .releases import ReleaseChecks, version_of
from .verdicts import LIVE_STATES, Verdicts
from .workflows import WorkflowAnswers

NOT_RELEASED_STATUSES = ("in-progress", "draft")    # Dataverse's releaseStatus for a step before the release ("done" after it; HttpSendReceiveClientStep)
NOT_RELEASED_NOTE = ("this version is not released yet, so nothing is recorded: the publication notice runs after a release "
                     "(PostPublishDataset); this installation seems to run it before (PrePublishDataset), where the gate workflow belongs")


ROOT_KEY_FILENAME = "archive-root-key.pem"      # the root's public key, deposited once beside the snapshots
SERVICE_ROLE = "curator"                          # what the service's account gets on each registered draft: files, fields, publishing
TOKEN_FORGOTTEN = ("the service used your Dataverse API token once, to create or open the draft and to make its own Dataverse "
                   "account, Certify Service, a curator of that draft, and has forgotten the token: recreate your token now (your "
                   "name, API Token, Recreate Token) so that the copy you pasted stops working. The curator role is how the service "
                   "stores the packed file, writes the certificate fields and publishes on your word; it shows on the dataset's "
                   "Permissions page, and you may remove it there once the version is published")
TOKEN_KEPT = ("this service has no Dataverse account of its own, so it keeps your API token until the certificate is sealed "
              "and the version published: recreate your token after publishing (your name, API Token, Recreate Token)")
# What the operator reads in the log when the archive reissued a receipt for cause, by the cause (records.REISSUE_FOR_*).
REISSUE_NOTES = {
    records.REISSUE_FOR_WINDOW: ("the receipt's public time mark confirmed outside the protocol's window; the archive reissued the receipt, "
                                 "and the author was told to run again under the new seed"),
    records.REISSUE_FOR_DEADLINE: ("the archive started over: twelve hours after the receipt was issued no Bitcoin block had recorded its hash, "
                                   "and this archive has no wallet to pay for a transaction of its own, so the receipt was reissued; the author "
                                   "was told to run again under the new seed, and that nothing on their side caused it"),
}


class CertifyDV:
    def __init__(self, config: Config, *, archive: Archive | None = None, mailer: Mailer | None = None) -> None:
        self.config = config
        self.store = Store(Path(config.state_dir))
        self.dv = DataverseClient(config.dataverse_url, config.service_api_token, ca_file=config.ca_file)
        self.archive = archive or Archive(Path(config.archive_state_dir))
        self.public_url = config.public_url.rstrip("/")
        self._fields_mode: str | None = None
        self._service_account: tuple[str, dict[str, Any]] | None = None       # (the token asked with, the account)
        self.uploaders = Uploaders(self.store, self.archive.accounts)
        self.files_page = FilesPage(Path(config.state_dir) / "files", self.archive, self.store, config.package_filename,
                                    lambda pid: dataset_page_url(self.dataverse_public_url, pid), self._title_from_dataverse)
        self.fields = FieldWriter(store=self.store, archive=self.archive, config=config, access_for=self._access,
                                 fields_mode=self.fields_mode, bundle_url=self.bundle_url)
        self.verdicts = Verdicts(store=self.store, archive=self.archive, block=config.metadata_block, access_for_dataset=self._access_for_dataset,
                                 unregistered_ok=config.gate_unregistered == "ok")
        self.releases = ReleaseChecks(store=self.store, archive=self.archive, verdicts=self.verdicts,
                                      reader=lambda: DatasetAccess(self.dv, None, config.service_api_token), log=self.store.log,
                                      interval_seconds=config.release_check_seconds, batch=config.release_check_batch)
        self.answers = WorkflowAnswers(self.dv, self.store.log, delay_seconds=config.gate_callback_delay_seconds,
                                       retries=config.gate_callback_retries)
        self.lookups = Lookup(dataverse_url=config.dataverse_url, store=self.store, archive=self.archive, public_url=self.public_url,
                              block=config.metadata_block, ca_file=config.ca_file)
        sender = mailer or config.mailer()
        self.notices = Notices(store=self.store, archive=self.archive, mailer=sender,
                               dataset_url=lambda pid: dataset_page_url(self.dataverse_public_url, pid), tool_url=self.tool_url,
                               citation_for=self.citation_for, contacts=config.contacts())
        self.watcher = Watcher(mailer=sender, contact=config.contact_software, public_url=lambda: self.public_url, log=self.store.log)
        self._server: ThreadingHTTPServer | None = None
        self._timers = [
            Repeating("later pass", config.pass_interval_seconds, self.run_pass, self._timer_failed),
            Repeating("anchor", config.anchor_interval_seconds, self.archive.anchor, self._timer_failed),
            Repeating("header chain", config.headers_interval_seconds, self.archive.update_headers, self._timer_failed),
        ]
        if config.snapshot_dataset_pid:
            self._timers.append(Repeating("snapshot deposit", config.snapshot_interval_seconds, self.deposit_snapshot, self._timer_failed))
        self.store.log("start", version=__version__, archive=self.archive.name, key_id=self.archive.keys.key_id, dataverse=config.dataverse_url)

    # -- serving -------------------------------------------------------------

    def serve_in_thread(self) -> str:
        self._server = start_server(self, self.config.host, self.config.port)
        host, port = self._server.server_address[:2]
        if self.config.port == 0:
            # Tests ask for any free port; the public address has to follow it.
            self.public_url = f"http://{host}:{port}"
        threading.Thread(target=self._server.serve_forever, daemon=True, name="certify-dv").start()
        return self.public_url

    def serve_forever(self) -> None:
        hold = self.archive.hold_as_service()            # the operator's key changes refuse while the service runs (archive_service.service)
        self._server = start_server(self, self.config.host, self.config.port)
        for timer in self._timers:
            timer.start()
        print(f"[certify-dv {__version__}] listening on http://{self.config.host}:{self.config.port} "
              f"(public address {self.public_url}); archive '{self.archive.name}' in {self.archive.state}; "
              f"Dataverse at {self.config.dataverse_url}")
        try:
            self._server.serve_forever()
        except KeyboardInterrupt:
            print("\n[certify-dv] shutting down")
        finally:
            hold.release()
            self.close()

    def close(self) -> None:
        for timer in self._timers:
            timer.stop()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        self._server = None

    def _timer_failed(self, name: str, exc: Exception) -> None:
        self.watcher.failed(name, exc)

    def operator_ok(self, authorization: str | None) -> bool:
        """Whether a request carries the operator's secret (config operator_secret); never when none is set."""
        secret = self.config.operator_secret
        if not secret or not authorization or not authorization.startswith("Bearer "):
            return False
        return hmac.compare_digest(authorization[len("Bearer "):].strip(), secret)

    # -- helpers -------------------------------------------------------------

    @property
    def gate_base_url(self) -> str:
        """The address Dataverse's server calls for the two workflows."""
        return (self.config.service_url_for_dataverse or self.public_url).rstrip("/")

    @property
    def dataverse_public_url(self) -> str:
        """The Dataverse address people open in a browser; the API address unless set apart."""
        return (self.config.dataverse_public_url or self.config.dataverse_url).rstrip("/")

    def _dataverse_host(self) -> str:
        return urllib.parse.urlparse(self.dataverse_public_url).netloc or self.dataverse_public_url

    def tool_url(self, pid: str) -> str:
        """The certification checklist of one dataset, the page an author comes back to."""
        return f"{self.public_url}/tool?" + urllib.parse.urlencode({"datasetPid": pid})

    def bundle_url(self, certificate_hash: str) -> str:
        return f"{self.public_url}/bundle/{certificate_hash}"

    def files_url(self, receipt_hash: str) -> str:
        """The page where a sealed deposit's files are read one by one or as a zip (files_page.py)."""
        return f"{self.public_url}/files/{receipt_hash}"

    def fields_mode(self) -> str:
        """"block" or "standard" (see Config.certificate_fields_mode). In "auto" the
        installation is asked once whether it has the block; the answer is kept."""
        wanted = (self.config.certificate_fields_mode or "auto").lower()
        if wanted in ("block", "standard"):
            return wanted
        if self._fields_mode is None:
            try:
                self.dv.request("GET", f"/api/metadatablocks/{self.config.metadata_block}", token=False)
                self._fields_mode = "block"
            except DataverseError as exc:
                if exc.status == 404:
                    self._fields_mode = "standard"
                else:
                    # Unreachable or an odd answer: do not decide yet; behave as built.
                    return "block"
            self.store.log("fields_mode", mode=self._fields_mode, block=self.config.metadata_block)
        return self._fields_mode

    def _access(self, registration: dict[str, Any] | None) -> DatasetAccess:
        return DatasetAccess(self.dv, registration, self.config.service_api_token)

    def service_account(self) -> dict[str, Any] | None:
        """The service's own Dataverse account (config `service_api_token`), asked once: its identifier
        and display name. None without the setting, or when Dataverse does not know the token."""
        token = self.config.service_api_token
        if not token:
            return None
        if self._service_account is None or self._service_account[0] != token:
            try:
                me = self.dv.with_token(token).me()
            except DataverseError as exc:
                self.store.log("service_account_unavailable", error=exc.message)
                return None
            self._service_account = (token, {"identifier": str(me.get("identifier") or me.get("userName") or "").lstrip("@"),
                                             "displayName": me.get("displayName")})
        return self._service_account[1]

    def _access_for_dataset(self, pid: str) -> DatasetAccess:
        """Reading a dataset at publish time. A dataset that came through the Certify button is read
        with the newest permission the button gave (its signed addresses), since the service's own
        account holds no role on such a draft (demo.dataverse.org, 2 November 2026: the gate refused a
        sealed certificate with "User @CertifyService is not permitted"); otherwise the service account
        if there is one, otherwise the most recent registration, otherwise no credentials (a released
        version is public)."""
        registrations = self.store.registrations_for_dataset(pid)
        signed = [r for r in registrations if r.get("mode") == "signed"]
        if signed:
            newest = max(signed, key=lambda r: r.get("created_unix") or 0)
            return DatasetAccess(self.dv, newest, self.config.service_api_token)
        if self.config.service_api_token:
            return DatasetAccess(self.dv, None, self.config.service_api_token)
        return DatasetAccess(self.dv, registrations[-1] if registrations else None, None)

    def _registration(self, secret: str) -> dict[str, Any]:
        registration = self.store.registration(secret)
        if registration is None:
            raise ServiceError(401, "unknown uploader secret: register this dataset with the service first")
        return registration

    # -- registration --------------------------------------------------------

    def register(self, body: dict[str, Any]) -> dict[str, Any]:
        """Bind an author's Dataverse account and one draft dataset to an uploader secret the
        author's program will present."""
        dv_token = body.get("dataverse_token")
        if not dv_token:
            raise ServiceError(400, "dataverse_token is required: make one on your Dataverse account page (your name, API Token)")
        user_client = self.dv.with_token(str(dv_token))
        try:
            me = user_client.me()
        except DataverseError as exc:
            if exc.status in (401, 403):
                raise ServiceError(401, f"Dataverse did not accept this API token ({exc.message})") from exc
            raise ServiceError(503, f"Dataverse could not be asked who holds this token ({exc.message}); the token was not judged: "
                                    "wait a few minutes and register again with the same token") from exc      # an outage is not the author's doing (2026-10-18)
        identifier = str(me.get("identifier") or me.get("userName") or me.get("persistentUserId") or "").lstrip("@")
        provider = str(me.get("authenticationProviderId") or "").lower()
        login_kind = "orcid" if "orcid" in provider else "account"
        pid, created = self._draft_for(body, user_client, me, identifier)
        try:
            dataset = user_client.dataset(pid)
        except DataverseError as exc:
            raise ServiceError(exc.status or 502, f"Dataverse would not show dataset {pid} to this token: {exc.message}") from exc
        if (dataset.get("latestVersion") or {}).get("versionState") != "DRAFT":
            raise ServiceError(409, f"dataset {pid} has no draft version; create a new draft first")

        pseudonym, secret = self.uploaders.secret_for(f"{self._dataverse_host()}/{identifier}", login_kind)
        email = me.get("email") if body.get("notify", True) else None       # for the notices only
        account = self.service_account()
        if account:
            self._grant_service(user_client, pid, account["identifier"])
        record = {
            "mode": "service" if account else "token", "dataset_pid": pid, "dataset_id": dataset.get("id"),
            "pseudonym": pseudonym, "login_kind": login_kind, "user": {"identifier": identifier, "displayName": me.get("displayName")},
            "email": email,
        }
        if not account:
            record["dataverse_token"] = str(dv_token)      # no account of its own: the service must keep the author's token
        self.store.register(secret, record)
        self.store.log("register", dataset_pid=pid, pseudonym=pseudonym, login_kind=login_kind, created=created, token_kept=not account)
        return {
            "uploader_secret": secret,
            "archive_url": self.public_url,
            "dataset_pid": pid,
            "dataset_created": created,
            "dataset_url": dataset_page_url(self.dataverse_public_url, pid),
            "pseudonym": pseudonym,
            "login_kind": login_kind,
            "token_kept": not account,
            "token_advice": TOKEN_KEPT if not account else TOKEN_FORGOTTEN,
            # Promised only when this service can send mail (config smtp_*); otherwise the status route and the Certify page carry the seal.
            "notices": "the seal is emailed to your Dataverse account's address" if email and self.notices.mailer is not None else None,
            "next": "put the uploader secret in a file of its own; then certify close <folder> --archive <archive_url>, "
                    "certify deposit --work <folder>-certified --archive <archive_url> --secret-file <file>, certify run, "
                    "certify submit; the deposit lands in the draft dataset above",
        }

    def _grant_service(self, user_client: DataverseClient, pid: str, identifier: str) -> None:
        """The author's token's one use beyond the draft itself: the service's account becomes a
        curator of this draft (it adds the files, writes the fields and publishes on the author's
        word), so the token need not be kept. A second registration finds the role in place."""
        try:
            held = {str(a.get("assignee") or "").lstrip("@") for a in user_client.role_assignments(pid)}
            if identifier not in held:
                user_client.assign_role(pid, f"@{identifier}", SERVICE_ROLE)
        except DataverseError as exc:
            raise ServiceError(exc.status or 502, f"Dataverse would not let the service's account ({identifier}) work on dataset {pid}: {exc.message}") from exc

    def _draft_for(self, body: dict[str, Any], user_client: DataverseClient, me: dict[str, Any], identifier: str) -> tuple[str, bool]:
        """An existing draft by its persistent identifier, or a new draft in the named collection
        from the site's form object (title, authors, contact_email, description, subjects) or flat fields."""
        if body.get("dataset_pid"):
            return str(body["dataset_pid"]), False
        alias = body.get("collection")
        if not alias:
            raise ServiceError(400, "give dataset_pid (an existing draft) or collection (to create a new draft)")
        meta = body.get("dataset_metadata") if isinstance(body.get("dataset_metadata"), dict) else {}
        authors = meta.get("authors") or ([body["author_name"]] if body.get("author_name") else None) \
            or [str(me.get("displayName") or identifier)]
        subjects = meta.get("subjects") or ([body["subject"]] if body.get("subject") else None) or ["Social Sciences"]
        dataset_json = DataverseClient.minimal_dataset(
            title=str(meta.get("title") or body.get("title") or f"Replication data for {me.get('displayName') or identifier}"),
            authors=[str(a) for a in authors],
            author_affiliation=body.get("author_affiliation") or me.get("affiliation"),
            contact_name=str(body.get("contact_name") or me.get("displayName") or identifier),
            contact_email=str(meta.get("contact_email") or body.get("contact_email") or me.get("email") or ""),
            description=str(meta.get("description") or body.get("description") or "Replication files, certified once before publication."),
            subjects=[str(s) for s in subjects],
        )
        try:
            made = user_client.create_dataset(str(alias), dataset_json)
        except DataverseError as exc:
            raise ServiceError(exc.status or 502, f"Dataverse would not create the draft: {exc.message}") from exc
        return str(made.get("persistentId")), True

    def _register_from_callback(self, callback_b64: str) -> dict[str, Any]:
        """The guided path: Dataverse launched the tool from the dataset page and handed it a
        signed callback, whose answer carries signed, time-limited URLs for this one draft. No API
        token. Which dataset and which user: only what Dataverse signed. The callback's own address
        names both (checked in tool_callback); every signed URL must be for the same dataset and
        user; and the dataset is opened once through its signed address, whose answer gives the
        persistent identifier. The page's own query is never believed (2 November 2026, after the
        adversarial check: a tester could name someone else's dataset there, and the victim's
        publication would then be judged on the tester's draft)."""
        callback = self.dv.tool_callback(callback_b64)
        data = self.dv.signed_urls(callback)
        signed = data.get("signedUrls") or data.get("signed_urls") or []
        if not signed:
            raise ServiceError(502, "Dataverse's callback carried no signed URLs")
        for entry in signed:
            if self.dv.signed_url_facts(entry.get("signedUrl", "")) != (callback.dataset_id, callback.user):
                raise ServiceError(502, "Dataverse's callback carried an address that is not a signed address for this dataset and user")
        by_name = {entry.get("name"): entry.get("signedUrl") for entry in signed}
        if not by_name.get("getDataset"):
            raise ServiceError(502, "Dataverse's callback carried no signed address to read the dataset")
        try:
            dataset = self.dv.request("GET", "", url=by_name["getDataset"], token=False)
        except DataverseError as exc:
            raise ServiceError(502, f"the signed addresses did not open the dataset: {exc}") from exc
        pid = dataset_pid(dataset)
        if pid is None or int(dataset.get("id", -1)) != callback.dataset_id:
            raise ServiceError(502, "the signed addresses opened a dataset other than the one the callback names")
        named = _launch_parameters(data).get("datasetPid")
        if named and str(named) != pid:
            raise ServiceError(502, "Dataverse's callback names a dataset other than the one its addresses open")
        pseudonym, secret = self.uploaders.secret_for(f"{self._dataverse_host()}/{callback.user}", "account")
        self.store.register(secret, {
            "mode": "signed", "dataset_pid": pid, "dataset_id": str(callback.dataset_id), "pseudonym": pseudonym, "login_kind": "account",
            "signed_urls": signed, "signed_until": min((e.get("timeOut", 0) for e in signed), default=None),
        })
        self.store.log("register_signed", dataset_pid=pid, pseudonym=pseudonym)
        return {"uploader_secret": secret, "pseudonym": pseudonym, "dataset_pid": pid}

    # -- deposit -------------------------------------------------------------

    def deposit_image(self, secret: str, image_id: str, receive: Callable[[Path], Path]) -> dict[str, Any]:
        """The author's container image into the archive's store (paper S2.1), under the registered
        uploader and the id the capsule records: `receive` streams the request's body into the path
        the store gives it."""
        self._registration(secret)
        record = self.archive.deposit_image(secret, image_id, receive(self.archive.images.receive()))
        self.store.log("image_deposited", image_id=record["image_id"], size=record["size"])
        return image_answer(record)

    def deposit(self, body: dict[str, Any], secret: str) -> tuple[int, dict[str, Any]]:
        """The archive's deposit, then the same bytes into the draft dataset as one opaque file."""
        registration = self._registration(secret)
        request = deposit_request(body, secret)
        body.pop("package", None)                           # the encoded copy is not needed from here on; a large one is hundreds of megabytes
        elsewhere = self.store.deposit_by_package(sha256_hex(request.packed))
        if elsewhere and elsewhere.get("dataset_pid") != registration["dataset_pid"]:
            self.store.log("deposit_refused_elsewhere", dataset_pid=registration["dataset_pid"], other_dataset_pid=elsewhere["dataset_pid"],
                           package_hash=elsewhere.get("package_hash"))
            return 409, {"error": f"these exact files are already deposited as dataset {elsewhere['dataset_pid']} (receipt {elsewhere.get('receipt_hash')}); "
                                  "the archive issues one receipt per set of bytes, so continue with that dataset, or change the files for a new one",
                         "dataset_pid": elsewhere["dataset_pid"], "receipt_hash": elsewhere.get("receipt_hash")}
        outcome = self.archive.deposit(request)
        record = outcome.record
        receipt_hash, package_hash, pid = record["receipt_hash"], record["package_hash"], registration["dataset_pid"]
        restricted, held = bool(record.get("restricted")), list(record.get("held") or [])
        known = self.store.deposit(receipt_hash) or {}
        access = self._access(registration)
        files = self._unpacked(request.packed)
        roles = roles_of(files)
        entries, not_shown = plan(files, self._show_limits(), roles)
        title = self._title(access, pid) or known.get("dataset_title")
        description = package_description(title=title, files=files, roles=roles, package_hash=package_hash, packed_size=len(request.packed),
                                          files_url=self.files_url(receipt_hash), shown=len(entries), shown_folders=folders_used(entries),
                                          restricted=restricted)
        try:
            datafile = self._store_package(access, pid, request.packed, package_hash, restricted, description)
        except DataverseError as exc:
            self.store.log("deposit_storage_failed", receipt_hash=receipt_hash, dataset_pid=pid, error=str(exc))
            return 502, {"error": f"the archive signed the receipt but the packed file could not be stored in the draft dataset "
                                  f"({exc.message}); run the deposit again and the receipt is reused", "receipt_hash": receipt_hash}
        shown = self._show_files(access, pid, files, entries, not_shown, roles, restricted, known)
        page = dataset_page_url(self.dataverse_public_url, pid)
        if restricted or held:
            self._set_terms(access, pid, receipt_hash, restricted, held, page)
        salt_file_id = self._store_salt(access, pid, body.get("held_salt")) if held and body.get("held_salt") else None
        if restricted:
            self.archive.note_access_request(receipt_hash, access_request_note(page))
        self.store.save_deposit(receipt_hash, {
            **known,
            "receipt_hash": receipt_hash, "dataset_pid": pid, "dataset_id": registration.get("dataset_id"), "dataset_title": title,
            "secret_hash": secret_hash(secret), "pseudonym": registration.get("pseudonym"), "package_hash": package_hash,
            "file_id": datafile.get("id"), "filename": datafile.get("filename"), "receipt_line": record["ledger_position"],
            "deposited_unix": known.get("deposited_unix") or int(time.time()),
            "certificate_hash": known.get("certificate_hash"), "state": known.get("state"),
            "metadata_written": known.get("metadata_written", False),
            "restricted": restricted, "held": held, "evidence_file_id": known.get("evidence_file_id"),
            "held_salt_file_id": salt_file_id or known.get("held_salt_file_id"),
            "loose_files": shown,
        })
        self.store.log("deposit", receipt_hash=receipt_hash, dataset_pid=pid, package_hash=package_hash,
                       file_id=datafile.get("id"), replayed=outcome.replayed, restricted=restricted, held=len(held))
        answer = deposit_answer(self.archive, outcome)
        answer["dataverse"] = {"dataset_pid": pid, "dataset_url": page, "file_id": datafile.get("id"), "filename": datafile.get("filename"),
                               "sha256": package_hash, "restricted": restricted, "held": held,
                               "held_salt_file_id": salt_file_id or known.get("held_salt_file_id"), "files_shown": len(shown)}
        return 200, answer

    def _store_package(self, access: DatasetAccess, pid: str, packed: bytes, package_hash: str, restricted: bool,
                       description: str) -> dict[str, Any]:
        """Put pack(P*) into the draft as one file whose bytes are exactly the deposit, under the
        description descriptions.py composed. A file with the same bytes is reused; an older
        packed file under the package name is replaced.
        The pack is not a zip, so Dataverse stores it whole; the stored fingerprint is checked
        before returning. A restricted deposit's file is a restricted file (paper S3.5)."""
        name = self.config.package_filename
        for entry in access.draft_files(pid):
            datafile = entry.get("dataFile", entry)
            if file_sha256(access, datafile) == package_hash:
                if restricted and not entry.get("restricted"):
                    access.restrict_file(datafile["id"])
                    self.store.log("package_restricted", dataset_pid=pid, file_id=datafile["id"])
                return datafile
            if datafile.get("filename") == name:
                access.delete_file(datafile["id"])
                self.store.log("package_replaced", dataset_pid=pid, old_file_id=datafile["id"])
        added = access.add_file(pid, name, packed, description, restrict=restricted)
        kept = [d for d in added if file_sha256(access, d) == package_hash]
        if kept:
            self.store.log("package_stored", dataset_pid=pid, file_id=kept[0].get("id"), filename=kept[0].get("filename"))
            return kept[0]
        for datafile in added:
            access.delete_file(datafile["id"])
        raise DataverseError(0, "Dataverse did not keep the packed file byte for byte; the deposit cannot be stored there")

    def _show_files(self, access: DatasetAccess, pid: str, files: Mapping[str, bytes], entries: list[Entry], why: str | None,
                    roles: Mapping[str, Role], restricted: bool, known: dict[str, Any]) -> list[dict[str, Any]]:
        """The author's files beneath the packed file, for reading (loose_files.py): the pack's
        entries as ordinary files grouped by what they are (the README at the top; code, data,
        results, support), the author's own folders inside, within the installation's limits
        (`entries` and `why` are the plan).
        Copies an earlier deposit of this dataset showed that are not in this pack are removed,
        and copies already in place are kept. One file that cannot be shown is logged and passed
        over, never fatal: the packed file is the deposit."""
        wanted = {(entry.folder, entry.filename): entry for entry in entries}
        present: dict[tuple[str, str], dict[str, Any]] = {}
        for item in access.draft_files(pid):
            datafile = item.get("dataFile", item)
            present[(str(item.get("directoryLabel") or ""), str(item.get("label") or datafile.get("filename") or ""))] = datafile
        earlier = {rec["file_id"]: rec for d in self.store.deposits_for_dataset(pid) for rec in (d.get("loose_files") or []) if rec.get("file_id")}
        earlier.update({rec["file_id"]: rec for rec in (known.get("loose_files") or []) if rec.get("file_id")})
        kept: list[dict[str, Any]] = []
        for rec in earlier.values():
            at = (str(rec.get("folder") or ""), str(rec.get("filename") or ""))
            datafile = present.get(at)
            if datafile is None or datafile.get("id") != rec["file_id"]:
                continue
            want = wanted.get(at)
            if want is not None and want.sha256 == rec.get("sha256"):
                kept.append(rec)
            else:
                access.delete_file(datafile["id"])
                self.store.log("shown_file_removed", dataset_pid=pid, file_id=datafile["id"], path=rec.get("path"))
        if why:
            self.store.log("files_not_shown", dataset_pid=pid, reason=why, count=len(files), bytes=sum(len(b) for b in files.values()))
            return []
        have = {(rec["folder"], rec["filename"]) for rec in kept}
        shown, failed = list(kept), 0
        for entry in entries:
            if (entry.folder, entry.filename) in have:
                continue
            try:
                made = access.add_file(pid, entry.filename, files[entry.path], shown_description(roles[entry.path], self.config.package_filename),
                                       content_type=content_type(entry.filename), restrict=restricted, directory_label=entry.folder or None)
            except DataverseError as exc:
                failed += 1
                self.store.log("shown_file_failed", dataset_pid=pid, path=entry.path, error=exc.message)
                continue
            if made:
                shown.append(shown_record(entry, made[0]))
        self.store.log("files_shown", dataset_pid=pid, count=len(shown), failed=failed)
        return shown

    @staticmethod
    def _unpacked(packed: bytes) -> dict[str, bytes]:
        """The pack's files, for the words and the shown copies; none when the bytes cannot be read
        (the archive has checked them already)."""
        try:
            return unpack(packed)
        except PackError:
            return {}

    def _show_limits(self) -> Limits:
        return Limits(self.config.show_files, self.config.show_files_max_count, self.config.show_files_max_bytes)

    def _title_from_dataverse(self, pid: str) -> str | None:
        """A dataset's title read with the service's own account (a published version, or a draft
        the account has a role on); None when Dataverse will not say."""
        try:
            return title_of(self.dv.dataset(pid))
        except DataverseError:
            return None

    def _title(self, access: DatasetAccess, pid: str) -> str | None:
        """The draft's title, for the words; a Dataverse that will not answer leaves it unknown."""
        try:
            return title_of(access.dataset(pid))
        except DataverseError as exc:
            self.store.log("title_unread", dataset_pid=pid, error=exc.message)
            return None

    def _store_salt(self, access: DatasetAccess, pid: str, encoded: Any) -> int | None:
        """The held salt file a deposit with held files carries (paper S3.5): into the draft as a
        restricted file, replacing an earlier one, so a reader who holds the same data under the
        same terms can request it and check the held declaration. A failure is logged, not fatal:
        the author can add the file by hand."""
        try:
            data = base64.b64decode(str(encoded), validate=True)
        except (ValueError, TypeError):
            self.store.log("held_salt_unreadable", dataset_pid=pid)
            return None
        name = self.config.held_salt_filename
        try:
            for entry in access.draft_files(pid):
                datafile = entry.get("dataFile", entry)
                if datafile.get("filename") == name:
                    access.delete_file(datafile["id"])
            added = access.add_file(pid, name, data, "The salt file of the held data this replication dataset declares by fingerprint; "
                                                     "for a reader who holds the same data under the same terms.", restrict=True)
        except DataverseError as exc:
            self.store.log("held_salt_storage_failed", dataset_pid=pid, error=exc.message)
            return None
        file_id = added[0].get("id") if added else None
        self.store.log("held_salt_stored", dataset_pid=pid, file_id=file_id)
        return file_id

    def _set_terms(self, access: DatasetAccess, pid: str, receipt_hash: str, restricted: bool, held: list[dict[str, str]], page: str) -> None:
        """The version's Terms of Access and Request Access on, for a restricted deposit or one
        with held files; a failure is logged, never fatal, since the restriction itself is what
        protects the files and the terms are words for readers."""
        text = terms_of_access(dataset_url=page, package_filename=self.config.package_filename, evidence_filename=self.config.evidence_filename,
                               restricted=restricted, held=held, bundle_url=None)
        try:
            written = access.set_terms_of_access(pid, text, block=self.config.metadata_block, system_metadata_key=self.config.system_metadata_key)
        except DataverseError as exc:
            self.store.log("terms_of_access_failed", receipt_hash=receipt_hash, dataset_pid=pid, error=exc.message)
            return
        self.store.log("terms_of_access_written" if written else "terms_of_access_skipped", receipt_hash=receipt_hash, dataset_pid=pid)

    def _store_evidence(self, deposit: dict[str, Any]) -> None:
        """A restricted deposit's evidence into the draft as one restricted packed file, once the
        certificate is sealed (paper S3.5: the evidence set is served to approved readers only)."""
        if not deposit.get("restricted") or deposit.get("evidence_file_id") or not deposit.get("certificate_hash"):
            return
        receipt_hash, pid = deposit["receipt_hash"], deposit["dataset_pid"]
        archive_deposit = self.archive.deposits.get(receipt_hash)
        submission = self.archive.submissions.get(deposit["certificate_hash"])
        if archive_deposit is None or submission is None or submission["state"] not in (records.SEALED, records.CONFIRMED):
            return
        access = self._access(self.store.registration_for_deposit(deposit))
        try:
            for entry in access.draft_files(pid):
                datafile = entry.get("dataFile", entry)
                if datafile.get("filename") == self.config.evidence_filename:
                    access.delete_file(datafile["id"])
            added = access.add_file(pid, self.config.evidence_filename, evidence_pack(self.archive, archive_deposit, submission),
                                    f"The certified run's evidence for certificate {deposit['certificate_hash']}: transcripts, written files, "
                                    "manifests, one packed file (open it with `rulebook unpack`). Restricted: request access from the dataset's owner.",
                                    restrict=True)
        except DataverseError as exc:
            self.store.log("evidence_storage_failed", receipt_hash=receipt_hash, dataset_pid=pid, error=exc.message)
            return
        file_id = added[0].get("id") if added else None
        self.store.update_deposit(receipt_hash, evidence_file_id=file_id)
        self.store.log("evidence_stored", receipt_hash=receipt_hash, dataset_pid=pid, file_id=file_id)

    # -- submission ------------------------------------------------------------

    def submit(self, body: dict[str, Any], secret: str) -> tuple[int, dict[str, Any]]:
        """The archive's submission (the gate, the witness when the receipt's proof is confirmed),
        then the certificate fields on the draft."""
        self._registration(secret)
        request = submission_request(body, secret)
        record = self.archive.submit(request).record
        answer = submission_answer(record)
        receipt_hash = record["receipt_hash"]
        deposit = self.store.deposit(receipt_hash)
        if deposit is None:
            answer["dataverse"] = {"metadata_written": False,
                                   "error": "this receipt is not known to the Dataverse side; the deposit did not go through this service"}
            return 200, answer
        self.store.update_deposit(receipt_hash, certificate_hash=record["certificate_hash"], state=record["state"],
                                  exception_mark=record["exception_mark"], submitted_unix=deposit.get("submitted_unix") or int(time.time()))
        self.store.log("submit", receipt_hash=receipt_hash, certificate_hash=record["certificate_hash"], dataset_pid=deposit["dataset_pid"],
                       state=record["state"])
        page = dataset_page_url(self.dataverse_public_url, deposit["dataset_pid"])
        if record["state"] == records.REFUSED:
            answer["dataverse"] = {"dataset_pid": deposit["dataset_pid"], "dataset_url": page, "metadata_written": False,
                                   "error": "a refused certificate is not written onto the dataset"}
            return 200, answer
        written, error = self.fields.write(receipt_hash)
        answer["dataverse"] = {"dataset_pid": deposit["dataset_pid"], "dataset_url": page, "metadata_written": written, "error": error}
        if record["state"] in (records.SEALED, records.CONFIRMED):
            self._store_evidence(self.store.deposit(receipt_hash) or deposit)
            citation = self.citation_for(deposit)
            answer["dataverse"]["citation"] = citation.as_dict() if citation is not None else None
        return 200, answer

    # -- the citation ------------------------------------------------------------------

    # -- publishing on the author's word -------------------------------------

    def publish(self, body: dict[str, Any], secret: str) -> dict[str, Any]:
        """Publish the registered draft, on the author's word given to the author's program: with
        the service's account (a curator of the draft since registration) or the kept token.
        Refused until the certificate is sealed, since the publish check would refuse the version."""
        registration = self._registration(secret)
        pid = registration["dataset_pid"]
        kind = str(body.get("type") or "major")
        if kind not in ("major", "minor"):
            raise ServiceError(400, "type must be major or minor")
        if registration.get("mode") == "signed":
            raise ServiceError(409, "a registration made from the Certify tool's page cannot publish; publish on the draft's page in Dataverse")
        deposits = self.store.deposits_for_dataset(pid)
        latest = deposits[-1] if deposits else None
        if latest is None or archive_state(self.archive, latest) not in (records.SEALED, records.CONFIRMED):
            raise ServiceError(409, "the certificate is not sealed yet, and the publish check would refuse the version: wait for the seal, then publish")
        ok, message = self.verdicts.gate(pid)             # the publish check, run here as the installation's workflow runs it
        self.store.log("gate_verdict", dataset_pid=pid, invocation=None, ok=ok, message=message, source="service")
        if not ok:
            raise ServiceError(409, f"the publish check refused the version: {message}")
        access = self._access(registration)
        try:
            before = version_of(access.latest_published(pid))
            answer = access.publish(pid, kind)
        except DataverseError as exc:
            raise ServiceError(exc.status or 502, f"Dataverse would not publish {pid}: {exc.message}") from exc
        self.store.log("publish_requested", dataset_pid=pid, pseudonym=registration.get("pseudonym"), version_kind=kind)
        self._watch_release(pid, before)
        return {"dataset_pid": pid, "type": kind, "dataverse": answer if isinstance(answer, dict) else {"answer": answer},
                "next": f"watch {self.public_url}/status/{pid}: published_version appears once the version is released; "
                        "gate carries the reason when the publish check refused it"}

    def _watch_release(self, pid: str, before: str | None) -> None:
        """Where the installation runs no post-publish workflow, nobody tells the service that the
        version was released: watch Dataverse for it and record the archive's publication line
        (once; where the workflow runs, its notice has recorded it already)."""
        def watch() -> None:
            deadline = time.time() + self.config.release_watch_seconds
            while time.time() < deadline:
                time.sleep(self.config.release_poll_seconds)
                try:
                    version = version_of(self._access_for_dataset(pid).latest_published(pid))
                except DataverseError as exc:
                    self.store.log("release_watch_failed", dataset_pid=pid, error=exc.message)
                    continue
                if version is not None and version != before:
                    ok, message = self.verdicts.publication(pid, version)
                    self.store.log("release_watched", dataset_pid=pid, version=version, ok=ok, message=message)
                    return
            self.store.log("release_watch_ended", dataset_pid=pid, version_before=before)
        threading.Thread(target=watch, name=f"release-watch-{pid}", daemon=True).start()

    def citation_for(self, deposit: dict[str, Any]) -> Citation | None:
        """The dataset's formal citation as the author is to use it, read from Dataverse; None when
        Dataverse cannot be read for it (the guided path, or a failure, which is logged). A missing
        citation never stops anything: it is a courtesy, not evidence."""
        pid = deposit["dataset_pid"]
        access = self._access(self.store.registration_for_deposit(deposit))
        try:
            dataset = access.dataset(pid)
            state = (dataset.get("latestVersion") or {}).get("versionState")
            text = access.citation(pid, ":draft" if state == "DRAFT" else ":latest-published")
            if text is None:
                return None
            return compose(text, dataset, access.latest_published(pid))
        except DataverseError as exc:
            self.store.log("citation_unavailable", dataset_pid=pid, error=exc.message)
            return None

    # -- the fields, the later pass, the two workflows -------------------------------

    def write_certificate_fields(self, receipt_hash: str) -> tuple[bool, str | None]:
        return self.fields.write(receipt_hash)

    def refresh_fields(self, deposit: dict[str, Any]) -> None:
        self.fields.refresh(deposit)

    def run_pass(self) -> PassSummary:
        """The archive's later pass; a submission whose state changed gets its fields rewritten
        while its dataset is still a draft, and its author a notice when it was sealed or failed."""
        summary = self.archive.run_pass()
        for name in summary.unreadable_proofs:
            self.store.log("proof_unreadable", proof=name)
        for dead_hash, new_hash, cause in summary.reissued:
            self._receipt_reissued(dead_hash, new_hash, cause)
        for receipt_hash in summary.attested:
            self.store.log("attestation_requested", receipt_hash=receipt_hash)
        for receipt_hash, previous, replacement in summary.attestations_replaced:
            self.store.log("attestation_replaced", receipt_hash=receipt_hash, previous=previous, replacement=replacement,
                           note="the archive's own transaction lagged and was replaced by one with a higher fee")
        for receipt_hash in summary.attestations_confirmed:
            self.store.log("attestation_confirmed", receipt_hash=receipt_hash, note="the archive's own transaction is in a block; its proof is grafted")
        for problem in summary.attestation_problems:
            self.store.log("attestation_problem", note=problem)
        for position in summary.renewed:
            self.store.log("renewal_made", position=position, note="the stored evidence was hashed under the successor function and the statement signed")
        for position in summary.renewals_confirmed:
            self.store.log("renewal_confirmed", position=position)
        for problem in summary.renewal_problems:
            self.store.log("renewal_problem", note=problem)
        for certificate_hash in [*summary.sealed, *summary.confirmed, *summary.failed]:
            deposit = self.store.deposit_for_certificate(certificate_hash)
            if deposit is not None:
                self.fields.refresh(deposit)
                self._store_evidence(self.store.deposit(deposit["receipt_hash"]) or deposit)
        for deposit in self.store.all_deposits():
            if deposit.get("metadata_error") and deposit.get("certificate_hash") and deposit.get("state") != "reissued":
                self.fields.refresh(deposit)          # a write that failed (a dead permission, an outage) is tried again each pass (29 October 2026)
        self.releases.run()                           # a release nobody reported: the author's own Publish button where no workflow tells the service
        self.notices.after_pass(summary)
        self.store.log("pass_completed", sealed=len(summary.sealed), confirmed=len(summary.confirmed), failed=len(summary.failed),
                       still_pending=len(summary.still_pending), unreadable_proofs=len(summary.unreadable_proofs))
        return summary

    def _receipt_reissued(self, dead_hash: str, new_hash: str, cause: str) -> None:
        """The archive reissued a receipt for cause (paper S3.1): the dataset's record follows the
        replacement, and the author is told to deposit again, which returns it, and to run again.
        The cause is the window (the proof confirmed too late) or the deadline, at which an archive
        with no wallet starts over (11 December 2026); the operator reads either in the log, and the
        deadline case on /health and in an email to the software contact too."""
        known = self.store.deposit(dead_hash)
        if known is None:
            return
        self.store.update_deposit(dead_hash, state="reissued", reissued_to=new_hash, reissue_cause=cause)
        replacement = self.archive.deposits.get(new_hash) or {}
        later = max(int(time.time()), (known.get("deposited_unix") or 0) + 1)          # after the dead one, however fast this was
        self.store.save_deposit(new_hash, {**known, "receipt_hash": new_hash, "receipt_line": replacement.get("ledger_position"),
                                           "deposited_unix": later, "certificate_hash": None, "state": None,
                                           "metadata_written": False, "reissued_from": dead_hash, "reissue_cause": cause})
        archive_cause = (self.archive.deposits.get(dead_hash) or {}).get("superseded_cause")
        self.store.log("receipt_reissued", dataset_pid=known["dataset_pid"], dead_receipt_hash=dead_hash, receipt_hash=new_hash,
                       cause=cause, note=REISSUE_NOTES[cause] if cause in REISSUE_NOTES else archive_cause, archive_cause=archive_cause)
        if cause == records.REISSUE_FOR_DEADLINE:
            self.store.log("archive_started_over", dataset_pid=known["dataset_pid"], dead_receipt_hash=dead_hash, receipt_hash=new_hash,
                           note=REISSUE_NOTES[cause])
        self.notices.reissued(known, new_hash, cause)
        if cause == records.REISSUE_FOR_DEADLINE:
            self.notices.started_over(known, dead_hash, new_hash)

    def bundle_for_version(self, pid: str, version: str) -> bytes | None:
        """The certificate bundle by the dataset's identifier and version (paper S8, the interface's
        public reads): the sealed certificate whose publication line names that version."""
        for deposit in self.store.deposits_for_dataset(pid):
            if deposit.get("published_version") == version and deposit.get("certificate_hash"):
                return self.archive.bundle_zip(deposit["certificate_hash"])
        return None

    def deposit_snapshot(self) -> dict[str, Any] | None:
        """The archive's signed ledger snapshot into the snapshot dataset as today's file, and the
        root's public key once; then a new version, so the snapshot has a DOI and a version of its
        own (paper S8, "Ledger, proofs, and snapshots"). Needs the service's own API token."""
        pid = self.config.snapshot_dataset_pid
        if not pid:
            return None
        access = DatasetAccess(self.dv, None, self.config.service_api_token)
        if not access.has_auth:
            raise ServiceError(500, "the snapshot deposit needs service_api_token in config.json")
        day = time.strftime("%Y-%m-%d", time.gmtime())
        name = f"ledger-snapshot-{day}.json"
        snapshot = json.dumps(self.archive.snapshot(), indent=1, sort_keys=True).encode("utf-8")
        present = {entry.get("dataFile", entry).get("filename"): entry.get("dataFile", entry) for entry in _latest_files(access, pid)}
        if name in present:
            access.delete_file(present[name]["id"])
        access.add_file(pid, name, snapshot, f"The archive's signed ledger snapshot of {day}: every ledger line with its document, every signed "
                                             "head with its proof, and the key log. Other archives keep copies.", content_type="application/json")
        if ROOT_KEY_FILENAME not in present and self.archive.root_key is not None:
            access.add_file(pid, ROOT_KEY_FILENAME, self.archive.root_public.pem,
                            "The archive's root public key: the trust root under which its key log is checked.", content_type="application/x-pem-file")
        kind = "minor" if access.dataset(pid).get("publicationDate") else "major"
        access.publish(pid, kind)
        self.store.log("snapshot_deposited", dataset_pid=pid, filename=name, version_kind=kind, ledger_size=self.archive.ledger.size)
        return {"dataset_pid": pid, "filename": name, "version_kind": kind}

    def pass_health(self) -> dict[str, Any]:
        """When the later pass last completed and last failed, the error only while it is failing,
        and the last time the archive started over at the attestation deadline (the operator's
        view of it, beside the log's archive_started_over events)."""
        completed, failed = self.store.latest("pass_completed"), self.store.latest("timer_failed")
        failing = failed is not None and (completed is None or failed["unix"] > completed["unix"])
        started_over = self.store.latest("archive_started_over")
        return {"last_completed_unix": completed["unix"] if completed else None,
                "last_failed_unix": failed["unix"] if failed else None,
                "last_error": failed.get("error") if failing else None,
                "last_started_over": {"unix": started_over["unix"], "dataset_pid": started_over.get("dataset_pid"),
                                      "dead_receipt_hash": started_over.get("dead_receipt_hash"), "receipt_hash": started_over.get("receipt_hash"),
                                      "note": started_over.get("note")} if started_over else None}

    def gate(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Dataverse is about to publish a version and asks. Answer 'received' now; the verdict
        goes back on Dataverse's workflow endpoint once Dataverse has recorded that it is waiting."""
        invocation, pid = self._workflow_payload(payload, "gate")
        self.answers.answer_later("gate", invocation, pid, lambda: self._gate_answer(pid))
        return {"received": True, "dataset_pid": pid}

    def _gate_answer(self, pid: str) -> tuple[bool, str]:
        """The gate's verdict, or a plain refusal when Dataverse would not let the service read the
        version (on the button route, a permission that ran out), instead of a bare error."""
        try:
            return self.verdicts.gate(pid)
        except DataverseError as exc:
            return False, (f"the service could not read this version from Dataverse ({exc.message}); on the button route, "
                           "press Certify on the dataset's page again to renew the permission, then publish again")

    def published(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Dataverse published a version and tells us; the archive's publication line follows. The
        notice never blocks a publication: a version still in draft (the notice wired as the step
        before publishing, where the gate belongs; demo, 2026-10-30) is let through and nothing is
        recorded, and so is one the service cannot read now, whose line the pass records later."""
        invocation, pid = self._workflow_payload(payload, "published")
        version = f"{payload.get('majorVersion')}.{payload.get('minorVersion')}"
        if str(payload.get("releaseStatus") or "").lower() in NOT_RELEASED_STATUSES:
            self.store.log("published_before_release", dataset_pid=pid, invocation=invocation, version=version)
            self.answers.answer_later("publication", invocation, pid, lambda: (True, NOT_RELEASED_NOTE))
            return {"received": True, "dataset_pid": pid}
        self.answers.answer_later("publication", invocation, pid, lambda: self._publication_answer(pid, version))
        return {"received": True, "dataset_pid": pid}

    def _publication_answer(self, pid: str, version: str) -> tuple[bool, str]:
        """The publication verdict and, when it passed, the dataset's citation and the contact
        addresses: the answer is Dataverse's record of the step, so whoever reads it has them
        (whether the depositor sees the text is for the first live installation to show)."""
        try:
            ok, message = self.verdicts.publication(pid, version)
        except DataverseError as exc:
            self.store.log("publication_deferred", dataset_pid=pid, version=version, error=exc.message)
            return True, (f"the service could not read the released version now ({exc.message}); "
                          "it records the publication on a later pass")
        if not ok:
            return ok, message
        deposit = next((d for d in self.store.deposits_for_dataset(pid) if d.get("published_version") == version), None)
        citation = self.citation_for(deposit) if deposit is not None else None
        parts = [message]
        if citation is not None:
            parts.append(f"Cite the data as: {citation.as_text()}")
        contacts = self.notices.contacts.in_one_line()
        if contacts:
            parts.append(contacts)
        return True, " ".join(parts)

    def _workflow_payload(self, payload: dict[str, Any], kind: str) -> tuple[str, str]:
        invocation = payload.get("invocationId")
        pid = payload.get("globalId") or payload.get("datasetPid")
        if not invocation or not pid:
            raise ServiceError(400, f"{kind} needs invocationId and globalId")
        self.store.log(f"{kind}_request", dataset_pid=pid, invocation=invocation,
                       version=f"{payload.get('majorVersion')}.{payload.get('minorVersion')}", release_status=payload.get("releaseStatus"))
        return str(invocation), str(pid)

    # -- read-only views ------------------------------------------------------------

    def lookup(self, text: str) -> dict[str, Any]:
        """The certification look-up for a journal or a reader (lookup.py): read-only, no token."""
        return self.lookups.answer(text)

    def status(self, pid: str) -> dict[str, Any]:
        known = self.store.deposits_for_dataset(pid)
        deposits = []
        for d in known:
            state = archive_state(self.archive, d)
            submission = self.archive.submissions.get(d["certificate_hash"]) if d.get("certificate_hash") else None
            deposits.append({
                "receipt_hash": d.get("receipt_hash"), "deposited_unix": d.get("deposited_unix"),
                "package_hash": d.get("package_hash"), "receipt_line": d.get("receipt_line"),
                "certificate_hash": d.get("certificate_hash"), "state": state,
                "witness_line": (submission or {}).get("ledger_position"), "exception_mark": (submission or {}).get("exception_mark"),
                "metadata_written": d.get("metadata_written", False), "metadata_error": d.get("metadata_error"),
                "bundle_url": self.bundle_url(d["certificate_hash"]) if d.get("certificate_hash") and state in LIVE_STATES else None,
                "files_url": self.files_url(d["receipt_hash"]) if state in LIVE_STATES and not d.get("restricted") else None,
                "publication_line": d.get("publication_line"), "published_version": d.get("published_version"),
                "reissued_from": d.get("reissued_from"), "reissued_to": d.get("reissued_to"), "reissue_cause": d.get("reissue_cause"),
                "restricted": d.get("restricted", False), "held": d.get("held", []), "evidence_file_id": d.get("evidence_file_id"),
                "held_salt_file_id": d.get("held_salt_file_id"), "files_shown": len(d.get("loose_files") or []),
            })
        gate = self.store.last_event("gate_verdict", pid)
        sealed = bool(deposits) and deposits[-1]["state"] in (records.SEALED, records.CONFIRMED)
        citation = self.citation_for(known[-1]) if sealed else None
        counters = self.archive.counters(known[-1]["receipt_hash"]) if known and known[-1].get("receipt_hash") else None
        return {"dataset_pid": pid, "dataset_url": dataset_page_url(self.dataverse_public_url, pid),
                "registrations": len(self.store.registrations_for_dataset(pid)), "deposits": deposits, "counters": counters,
                "disclosure": self._disclosure(known[-1]) if known else None,
                "citation": citation.as_dict() if citation is not None else None,
                "gate": {"ok": gate["ok"], "message": gate["message"], "unix": gate["unix"]} if gate else None,
                "links": {"root_key": f"{self.public_url}/rootkey", "public_key": f"{self.public_url}/pubkey", "key_log": f"{self.public_url}/keylog",
                          "heads": f"{self.public_url}/heads", "snapshot": f"{self.public_url}/snapshot"}}

    def _disclosure(self, deposit: dict[str, Any]) -> list[dict[str, Any]] | None:
        """For a disclosed-T2 certificate (paper S2.2): the closure report's measurement of each
        output, so readers see which outputs the author's two practice runs disagreed on."""
        certificate_hash = deposit.get("certificate_hash")
        if not certificate_hash or not self.archive.blobs.has(certificate_hash):
            return None
        certificate = json.loads(self.archive.blobs.read(certificate_hash))
        if (certificate.get("closure") or {}).get("tier") != "T2":
            return None
        archive_deposit = self.archive.deposits.get(deposit["receipt_hash"]) or {}
        closure_hash = archive_deposit.get("closure_hash")
        if not closure_hash or not self.archive.blobs.has(closure_hash):
            return None
        return disclosure(json.loads(self.archive.blobs.read(closure_hash)))

    def health(self) -> dict[str, Any]:
        return {"ok": True, "service": "certify-dv", "version": __version__,
                "archive": {"name": self.archive.name, "key_id": self.archive.keys.key_id, "ledger_size": self.archive.ledger.size,
                            "protocol_version": constants.PROTOCOL_VERSION},
                "dataverse": self.config.dataverse_url,
                # The decided mode once the installation has been asked; until then the setting.
                "certificate_fields": self._fields_mode or self.config.certificate_fields_mode,
                # The service's own account: with one, a registration uses the author's token once and forgets it.
                "service_account": (self.service_account() or {}).get("identifier"),
                # What one request may carry, and the dataset size that admits (limits.py); the archive's three ceilings beside it (rulebook.ceilings).
                "limits": {"max_request_bytes": self.config.max_request_bytes, "package_megabytes": package_megabytes(self.config.max_request_bytes)},
                "ceilings": self.archive.config.ceilings.to_mapping(),
                # The archive's stored chain of Bitcoin block headers: its tip, served whole at /headers (archive_service.headers).
                "headers": self.archive.headers.status(),
                # The renewals under a successor hash function: the function, the interval, the latest (archive_service.renewal).
                "renewal": self.archive.renewal_status(),
                "later_pass": self.pass_health()}

    def public_read(self, parts: list[str], query: Mapping[str, list[str]]) -> Read | None:
        """The files page's reads, then the archive's public reads, served at this address."""
        read = self.files_page.read(parts, self.public_url)
        return read if read is not None else public_read(self.archive, parts, query)

    def tool_page(self, query: dict[str, str]) -> str:
        pid = query.get("datasetPid") or ""
        made = problem = None
        if query.get("callback"):
            try:
                made = self._register_from_callback(query["callback"])
                pid = made["dataset_pid"]                               # the dataset Dataverse signed for, whatever the query said
            except (ServiceError, DataverseError) as exc:
                problem = str(exc)
        form = None
        if made is not None:
            form = button_route_form(dataset_pid=pid, repository_url=self.dataverse_public_url, service_url=self.public_url,
                                     secret=made["uploader_secret"], website_url=self.config.website_url)
        return tool_page(dataset_pid=pid, status=self.status(pid) if pid else None, archive_url=self.public_url, made=made, problem=problem,
                         contacts=self.notices.contacts, form=form)


def _launch_parameters(data: Mapping[str, Any]) -> dict[str, Any]:
    """The launch parameters in a callback's answer: one object keyed by name (Dataverse's
    URLTokenUtil.getParams), or a list of one-key objects as the manifest spells them."""
    raw = data.get("queryParameters") or {}
    if isinstance(raw, list):
        merged: dict[str, Any] = {}
        for item in raw:
            if isinstance(item, Mapping):
                merged.update(item)
        return merged
    return dict(raw) if isinstance(raw, Mapping) else {}


def _latest_files(access: DatasetAccess, pid: str) -> list[dict[str, Any]]:
    """The files of the dataset's draft, or of its latest released version when it has no draft
    (adding a file then opens a new draft, as Dataverse does)."""
    try:
        return access.draft_files(pid)
    except DataverseError as exc:
        if exc.status != 404:
            raise
        return (access.dataset(pid).get("latestVersion") or {}).get("files") or []
