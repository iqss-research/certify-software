# How an archive offers replication certification

An ongoing document for any archive or data repository that wants to certify the replication
datasets it holds. It is kept current as the software changes; the dated list at the end indicates what has changed and when.

The archive's duties described here are derived from the paper, King, Xu and Yang, *Replication
Certification at Publication*, at <https://gking.harvard.edu/certify>.

---

## 1. Who does what

A replication dataset (the data and code behind a published article) is certified when one
recorded run of it, on the author's computer, has been checked and signed by an archive. Three parties take part:

| Party | What they do | On whose computer |
|---|---|---|
| The author | prepares the files until two runs agree, deposits them, runs the analysis once more under the archive's seed, submits the certificate | their own |
| The archive | issues a signed receipt and the seed, checks the certificate against the protocol's rules, signs it, timestamps it in a public record, keeps a public ledger, links the certificate to the published dataset | the archive's |
| Anyone | looks up that a certificate exists, or recomputes every hash and signature, or re-runs a recorded step | their own |

The archive never runs the analysis. It hashes, signs, timestamps, stores and publishes. That is
why an archive can take the role at low cost: the work it adds is a signing service beside the
repository it already runs.

## 2. Our software, and which pieces are yours to reuse

The software is in five pieces. Four are the same for every archive; one is written per
repository.

| Piece | Where | Generic? | What it does |
|---|---|---|---|
| The rule book and checker, `rulebook` | `core/` | yes | every rule of the protocol as code, in one place, and `rulebook verify`, the program anyone runs on a certificate bundle |
| The author's program, `certify` | `author/` | yes | closes the dataset, runs it under the seed, writes the certificate; installed on the author's computer; speaks to the archive over HTTP only |
| The archive service, `archive_service` | `archive/` | yes | receipts and seeds, the checks and the witness, the ledger and its proofs, the key log, storage, crash recovery, the public reads |
| The connector, `certify_dv` | `connectors/dataverse/` | **no**, Dataverse's | the archive's face to one repository: finds the draft, stores the packed file in it, writes the certificate fields, answers the publish check, records the publication, notifies the author |
| The website | certify.iq.harvard.edu | yes | the form the author copies, the assistant's instructions, the downloadable program with its checksums |

The logic of the separation of parts:

1. **The author's program speaks only the archive's interface** (Section 4). It does not know
   which repository is behind the address it is given. Nothing on the author's side changes
   when a new repository joins.
2. **The archive service knows nothing about any repository.** Its code mentions Dataverse
   nowhere. It stores no dataset identifier and no DOI; deposits are keyed by receipt hash,
   submissions by certificate hash. The one thing it accepts about publication is an opaque
   document that the connector hands it, recorded as the ledger's P line.
3. **Every rule lives in the rule book**, and the author's program, the archive and the checker
   all read it from there. An archive that wrote its own service from the paper would still have
   to produce certificates that `rulebook verify` passes; the protocol is a closed specification,
   so two honest implementations compute the same hashes, seeds and grades.

So another archive has two ways in. **Run our archive service and write a connector**, as we
did for Dataverse: this is the intended way, and the rest of this document is written for it.
Or **build an archive of your own from the rule book**: possible, since the paper and the schema
are complete, but it means re-doing Section 3 in full, and the certificates must still pass the
same checker.

## 3. What an archive must do: the paper's checklist, and where our software does it

The paper lists the archive's duties in the order they are met. This table explains each and states 
where our archive service does it. "Built" means built and tested on
the team's test server against demo.dataverse.org; "connector" means the duty falls to the
repository side; "not yet" means it exists in no code of ours (Section 8 collects these).

| Duty, as the paper lists it | In plain words | Where | Status |
|---|---|---|---|
| Keys and the trust root | One signing key, since December 2026 an Ed25519 key and an ML-DSA-87 key under one key id, and one seed key for the verifiable random function, generated on the device that uses them and never copied off it, with the one-way chain of seed links drawn beside the seed key; a root key pair kept offline that signs only the key log; the root's public key, the pinned block hash and the key log published under version-specific DOIs | `archive_service/keys.py`, `keylog.py`, `seedchain.py`; `archive-service root-key`, `init`, `rotate` | built; the root's public key goes into the snapshot dataset with the first daily snapshot (the connector's `snapshot_dataset_pid`, 8 October 2026) |
| Draft until the certificate is linked | Accept the closed dataset into an unpublished draft; refuse an unrecognized build of the author's program; hash the bytes received, never an author-computed hash; run the dependency audit; read the public random value (the newest Bitcoin block with six confirmations) and refuse if no node answers; only then sign the receipt with its nonce and seed, append its ledger line, submit its hash to the timestamp service, and keep the draft unpublished | `deposit.py`, `pulse.py`, `timestamps.py`; the draft itself: connector | built |
| The attestation deadline | If twelve hours after issuing a receipt no Bitcoin block yet records its hash, conclude that something went wrong and start over: reissue the receipt for cause under a new seed, keep the dead receipt beside the replacement, and tell the depositor to run the certified run again and the operator what happened; or, where the archive keeps a funded wallet, pay instead to record the hash in a transaction of the archive's own, watch it until it confirms, raising the fee if it lags, and let the receipt's proof climb through that transaction to the block | `later_pass.py` (the deadline, the reissue through `deposit.reissue`), `attest.py` (the optional attestor, the watch, the fee bump), `wallet.py` (the archive's own key and the signed transaction), `blockproof.py` (the proof from the block); `archive-service wallet enable`, `wallet address`, `wallet balance`; the depositor's notice and the operator's log and `/health` line: connector | built; the default is to start over, since 11 December 2026 (the archive informs the depositor and the operator that the run must start over); the wallet is optional, built 10 December, exercised against the public explorer for the address and the balance and tested with stand-ins only, never with a transaction (Section 8); on the test server every receipt so far confirmed through the free calendars within about an hour, so the deadline has never come |
| After the certified run | One certificate per receipt; only the depositor (or an account it authorized) may submit; run every finding that can be judged now and refuse on any failure; wait for the receipt's proof to confirm inside the window; sign the witness; timestamp the certificate; expose one of five states: submitted, refused, sealed, confirmed, failed; an unchanged retry gets the same answer | `seal.py` (the gate, findings 1 to 6 and 9), `later_pass.py` (findings 7, 8, 10 and the states), `records.py`, `deposit.reissue` | built; the depositing account may let another account submit (`POST /authorize`, 8 October 2026); reissue for cause since 8 October (a receipt or witness the archive itself made unusable is reissued and both objects stay in the bundle); a refusal the archive's own key log caused is judged afresh once the log is right (21 October) |
| Storage | Content addressing: a file's name on disk is its hash; write to a temporary file, flush, re-read, re-hash, move into place read-only; quarantine a file whose bytes no longer match its name; serve the packed dataset as one opaque file, exempt from any unpacking; store the certificate and everything the check reads beside it | `storage.py`, `bundles.py`; the file in the repository: connector | built |
| The certificate field | Written by the signing service, read-only to depositors and curators; links the stored certificate and records its hash, the grade, the exception mark, the seed-sensitivity summary, the counts, the state; the version publishes only after the archive has checked that the linked certificate's receipt names this version's file | connector (`fields_writer.py`, `certificate_fields.py`, `verdicts.py`) | built for Dataverse |
| Ledger, proofs and snapshots | Append the D line at the receipt, the W line at the seal, the P line at publication; sign a head at the anchoring interval and timestamp it; serve heads, inclusion proofs and consistency proofs; deposit a signed snapshot of the whole ledger at least daily under its own DOI, mirrored by other archives; never rewrite a published version, never reduce a certified version to a bare tombstone; show the ledger's four counts on the landing page | `ledger.py` (an RFC 9162 Merkle log), `Archive.anchor`, `Archive.snapshot`, the connector's daily snapshot deposit and `/counters/<receipt hash>` | built since 8 October 2026: the snapshot is deposited daily as a new version of the dataset the connector names, the ledger's counts are served and shown on the Certify page ("The record"); the mirroring of snapshots is for other archives to do |
| Renewal | Re-timestamp the stored evidence under a successor hash function while SHA-256 still stands | `archive_service/renewal.py`: every stored object hashed under the function (sha3-256 by default) into a Merkle tree, the signed renewal statement on the ledger (kind `R`), its digest timestamped; bundles carry the renewals that cover them and the checker's part 8.3 reads them (`docs/schema-v1/renewal.md`) | built 11 December 2026 |
| The stored block headers | Store the Bitcoin block headers once, beside the proofs, so the check of every certificate's dates runs with no network: 80 bytes a block, each checked for continuity, the difficulty rule and its proof of work; serve the chain to readers, who pin one block hash beside the trust root | `archive_service/headers.py`; `archive-service headers fetch`; `GET /headers`; the checker's `rulebook verify --headers --pin-block` | built 10 December 2026; the fetch from a public explorer takes some hours, resumes where it stopped, and a timer keeps the chain current |
| Crash recovery | A work-log note before any permanent record; on startup, finish what completed and discard what did not; return a receipt only after its ledger line is durable | `worklog.py`, `Archive.recover` | built |
| Interface | Two writes behind a login (deposit, submit) and the public reads (Section 4) | `interface.py`, `http.py`; in front of a repository: the connector's handler | built |
| Operator change and the key log | Nothing already signed is signed again; a certificate is judged under the key that signed it; the key log, signed by the root, names each key's validity interval, successor and the recognized builds of the author's program | `keylog.py`, `Archive.rotate`, `recognize_builds` | built |
| Confidential data (three kinds, paper 3.5) | Data the archive may hold: store the dataset and the evidence under restricted access, serve them to approved readers only, publish the certificate as usual with the author's released estimates beside it, every per-file hash salted under a salt file inside the dataset. Data confined to a secure facility: accept the held files' hiding commitments without the bytes, require the facility's signed custodian statement before the witness and refuse on a failed finding. Data only the author licensed: accept the hiding commitments, name the author as custodian, keep the data's salt file under restricted access for a reader with the same licence | `deposit.py` (held declarations, the restricted flag), `seal.py` (the custodian statement, the published estimates and their salt), `bundles.py` (the public bundle with `access.json`, the evidence for the repository), `keylog.py` (`recognized_custodians`); the repository's access control and the custodian fields: connector | built on all three sides; in the Dataverse connector the restricted pieces are restricted files of the dataset and its owner approves readers (the author gates the salt file of licensed data; the paper has the archive serve it) |
| Revisions | A changed dataset is a new deposit naming its predecessor, a new seed, a new certificate, a new version; unchanged bytes replay the same receipt | `deposit.py` (`predecessor`, replay) | built |

## 4. The interface the author's program expects

This is the contract. An archive that answers these requests at one stable address can certify
for any author who installs the program from the website.

**Two writes, with `Authorization: Bearer <uploader secret>`:**

| Route | Body | Answer |
|---|---|---|
| `POST /deposit` | the packed dataset, the closure report, the build of the author's program, the predecessor (or null) | the signed receipt, its hash, the seed, whether it was replayed, the timestamp proof so far |
| `POST /submit` | the certificate (its canonical encoding), the step manifests, the transcripts, the blobs | the certificate's hash, its state, the witness when sealed, the refusal when refused, the exception mark |

**Public reads, no login:** `GET /receipt/<hash>`, `/submission/<hash>`, `/bundle/<hash>` (the
whole certificate folder as one zip, in the layout `rulebook verify` reads), `/heads` and
`/heads/<size>`, `/ledger/inclusion/<position>?head=<size>`, `/ledger/consistency?from=&to=`,
`/keylog`, `/snapshot`, `/pubkey`, `/rootkey`, `/health`, and `/headers` (the stored chain of Bitcoin
block headers, whole, or `/headers?from=&to=` for a range by height). A refusal answers 422 with a plain-words reason.
The exact bodies are in `docs/design/archive-interface.md`; the module `archive_service/interface.py`
is the one place they are spelled, and both the archive's own server and the connector call it.

**What the connector adds in front**, because the author's assistant needs them and the archive
service cannot know them: `POST /register`, which turns the author's repository credentials and
a draft into an uploader secret; `GET /status/<dataset identifier>`, the state of every deposit
of one dataset with its fields and citation; and `/health` answering `{"ok": true, ...}`. The
assistant finds the service's address through the repository (Dataverse publishes it in its list
of external tools) or from the form.

**How the archive recognizes the author's program.** The key log names the recognized builds:
version and a fingerprint of the installed files. A deposit from any other build is refused. The
website publishes the program with checksums of every file, so an author's assistant can check
what it installs, and the archive can check what deposited.

## 5. What the connector needs from the repository

The connector is the only piece a new repository writes, and it can only be written if the
repository offers the things below. Dataverse offered all of them without a change to its own
code; the middle column says how.

| The repository must | Dataverse's mechanism | For another repository |
|---|---|---|
| Hold an unpublished **draft** of a dataset, with files and metadata, that the service can read and write with the author's authority or a service account's | the native API with the author's token, or the external tool's signed URLs; a service account with view-draft and edit rights | any API that reads and writes drafts; the author's authority is needed at least once, to bind the author to the deposit |
| Store **one opaque file byte for byte** and report its SHA-256 | file upload with ingest off; `:FileFixityChecksumAlgorithm` SHA-256 (else the connector downloads and hashes) | no unpacking, no re-encoding, no "ingest"; a checksum the service can read, or a download |
| Carry **certificate fields on the version that only the service can write** | a custom metadata block protected as a system block (writes need a key only the service holds); or, where the block is not installed, a standard identifier field, a marked notes paragraph and a JSON file | a protected field set, or the same fallback |
| Let the service **refuse a publication** whose file is not the certified one, and **learn of a publication** afterwards | a pre-publish workflow step that waits for the service's `OK` or `FAIL`; a post-publish step that tells the service | hooks before and after publication; without them, a human check before publishing |
| Give each published version a **persistent identifier and freeze it** | a DOI with a version selector; a published version is never edited | version-specific identifiers; a withdrawn version keeps its page and its certificate |
| Tell the service **who the author is**, with what assurance | the account identifier and its login provider (ORCID counts as a stronger assurance) | an account identity; ORCID where available |
| Let authors **find the service** and, ideally, **be notified** | the external tool list and a Certify button on the draft; Dataverse's own notification when the publish check refuses (a message carried in the step's answer is possible, not yet tried by us) | a documented address; the repository's own notifications if a hook can carry a message |

Operations, beside the repository: a server with a public HTTPS address reachable by authors and
by the repository; hardened storage for the signing keys and the seed key (a hardware security
module where one exists); backups of the state folder; the two timers (the later pass every few
minutes, the anchor every hour); reach to a Bitcoin block explorer and to OpenTimestamps
calendars; and a sending email account if the service, not the repository, emails authors.

## 6. Writing a connector, step by step

Ours is `connectors/dataverse/certify_dv/`, about twenty small modules; its tests run against
a stand-in that imitates the dozen Dataverse API calls it uses, so no real installation is needed
to develop. A new connector follows the same shape:

1. **Configuration** (`config.py`): the repository's address, the service's public address, the
   archive's state folder, the fields mode, the service account, the timers, the contacts. Refuse
   unknown keys.
2. **Run the archive inside your process.** `Archive(state_folder)` opens it; `deposit`, `submit`,
   `run_pass`, `anchor`, `publish` and the reads are methods. Call `interface.deposit_request`,
   `submission_request`, `deposit_answer`, `submission_answer` and `public_read` so your routes
   cannot drift from the archive's own.
3. **Registration and accounts** (`service.register`, `uploaders.py`, `store.py`): check the
   author's credentials with the repository, find or create the draft, map the repository's
   identity to a pseudonym, create the archive account with its identity assurance, mint a fresh
   secret per registration, keep the mapping private.
4. **Deposit** (`service.deposit`, `_store_package`): hand the body to the archive; after it has
   signed, store the packed bytes in the draft as one file and compare the repository's checksum
   with the receipt's hash; if the repository cannot store the file, answer 502, and let a
   repeated deposit replay the receipt.
5. **Submit and the fields** (`service.submit`, `fields_writer.py`, `certificate_fields.py`): hand
   the body to the archive; write the fields from the archive's records, never from the author's
   request; rewrite them on every state change while the dataset is a draft; never edit a
   published version.
6. **The publish check and the publication line** (`verdicts.py`, `workflows.py`): before
   publication, confirm that the file in the version is exactly the certified one and that the
   fields name it, and answer OK or FAIL; after publication, call `Archive.publish` with the
   field's contents, the mutable state excluded, once per version.
7. **Public reads** at your address, so a reader with only the dataset page can fetch the bundle
   and the heads.
8. **The two timers** (`timers.py`): the later pass, which seals and confirms and reports each
   state change once, and the hourly anchor.
9. **The author's view** (`pages.py`, `notices.py`, `citation.py`): a status page per dataset,
   an email at the seal and at a failed later check (every message names where to turn), the
   dataset's formal citation with "Certified" appended and the sentence for the paper.
10. **An install command** that loads what the repository needs (for Dataverse: the metadata
    block, the tool, the two workflows) and prints the steps an administrator does by hand.
11. **Tests against a fake repository** for every path above, and one end-to-end run on a test
    installation with the author's program as an author would install it.

Pieces that do not touch the repository (the field values, the publication document, the
certified-file check, the notices, the citation sentence) live in a shared package, so that a
second connector is smaller than the first: `connectors/shared/` (the package `certify_shared`),
which the Dataverse connector imports.

## 7. What readers rely on: keys, the ledger, the check

- **Keys.** The signing keys, the seed key and the chain's secret live in the archive's state folder,
  mode 0600, created once and never overwritten; a rotation retires them to a folder named by the
  key id and writes a key log entry signed by the root. The root key signs nothing else and should live offline. Our code
  refuses to write keys inside a source repository.
- **The ledger** is an append-only Merkle log of four kinds of line: D (receipt), W (witness),
  K (key-log entry), P (publication). Heads are signed when the ledger has grown and timestamped;
  inclusion and consistency proofs are served on request; the signed snapshot holds every leaf
  with its document, every head with its proof, and the key log. Other archives mirror the
  snapshot; the mirror is what this archive cannot later revise.
- **The check** is `rulebook verify <bundle> --root-key <pem>`: ten findings, seconds, no login,
  offline once the bundle and the root key are in hand (the signing keys come from the key log the
  root signs, which the bundle carries; `--archive-key` pins a signing key directly instead); exit 0
  when nothing failed. The bundle's
  layout is the docstring of `core/rulebook/bundle/layout_v1.py`. "Unevaluated" is not "failed":
  timestamps take hours to confirm, and some parts only the archive can judge.
  `connectors/dataverse/scripts/reader_verify.py` shows a reader's full path from a dataset page.

## 8. Where things stand (10 December 2026)

**Built and tested:** all five pieces. The service has run on the team's test server at
`https://certify.iq.harvard.edu` against demo.dataverse.org since September 2026, where Dataverse's team
installed the metadata block, the Certify button, the two workflows and the SHA-256 setting (29 and 30
October 2026). On 2 November the whole path ran on demo through the Certify button and the protected
fields: deposit, fields at "submitted", the seal, the gate letting the version out, the release, the
notice, the publication line. The program's tests pass on Windows and Linux; a deposit from Windows has
not been tried. The website at the same address
is for authors first; this document and `connectors/dataverse/dataverse/INSTALL.md` are for archives.

**In the code, ahead of the test server:** the double signatures (Ed25519 and ML-DSA-87 on every signed
object) and the one-way chain of seed links of December 2026, which version 1 requires on every key and
receipt; the test server moves to them with its next release, as a fresh archive. Stata runs (the program
starts Stata in batch mode outside the tree, reads its log as the transcript and vendors the add-on
commands the scripts load) are built and tested; the released program on the website predates them. The
stored chain of Bitcoin block headers (the row above; `docs/schema-v1/headers.md`): the archive fetches
and checks it, serves it at `/headers`, and the checker reads it with `--headers` and `--pin-block`, so
findings 8 and 9 are evaluated offline; the test server's chain is fetched with its next release.

**The attestation deadline: starting over is the default, a wallet is optional** (the row above). Twelve
hours after a receipt is issued with no Bitcoin block yet recording its hash, an archive with no wallet
concludes that something went wrong and starts over (the protocol's rule since 11 December 2026): the later
pass reissues the receipt for cause at once, as it does after a late confirmation, under the next block's
public random value and a new seed, with the dead receipt and whatever proof it has kept beside the
replacement, and the connector tells the depositor by email and on the checklist page that the archive's
timestamp did not land in time, that nothing on their side caused it, and that the certified run must be
made again under the new seed (deposit again with the same files, which returns the replacement, then run
and submit); the operator reads it in the event log (`receipt_reissued` with the cause `deadline`, and
`archive_started_over`) and under `later_pass.last_started_over` on `/health`, and the software contact
(the settings' `contact_software`) is emailed the same facts, so that a person learns of it and not only
the log (`notice_sent` with `started_over_operator`). The replacement's receipt
names the dead one in `supersedes` with a null in place of a confirmed time (DRAFT spelling), which the
checker reads as this cause (finding 9.6).

An archive that would rather pay than start over runs `archive-service wallet enable <state> --network
mainnet` (or `--network signet` for a trial with free test coins), which writes the choice into the
archive's config, makes the wallet's key under `<state>/keys/` (owner-only permission; it never leaves the
folder, like the signing keys) and prints the address; the operator sends bitcoin to that address, checks
it with `wallet balance` (which also prints the fee now and what one attestation costs: a few hundred
satoshis at the fee rates of 2026, less than a cent, since the transaction is about 150 virtual bytes), and
restarts the service. From then on the later pass broadcasts a transaction of its own for any receipt
twelve hours old with no block yet, watches it, replaces it at a higher fee after `--bump-after` seconds
(two hours by default) up to `--fee-ceiling` satoshis per virtual byte (100 by default), and grafts the
proof from the block into the receipt's proof, so the receipt confirms without a reissue. With a wallet
that is empty the archive waits and names the address and the amount needed at every pass; it does not
start over, since the operator chose to pay. Whether the production archive gets a funded wallet, and how
much to put in it, is the operator's decision; on the test server the free calendars have confirmed every
receipt within about an hour, so neither path has been needed yet. How far the wallet path has been tried:
exercised against the public explorer for the address and the balance (on the signet test network, with an empty wallet) and tested with stand-ins only: no transaction has been made with it, on signet or on Bitcoin. The trial on signet ended before any transaction was made, once starting over became the default.

**Renewal (11 December 2026):** the last duty on the paper's list is built. The archive renews on its own once a
year (`archive-service renewal-schedule` changes the interval and the function; `archive-service renew` makes one by
hand with the service stopped): every stored object is hashed under the successor function, the signed statement
goes on the ledger, its digest is timestamped, and once the timestamp confirms every confirmed bundle is rewritten
with the renewals that cover it, a few per pass. `/health` shows the settings and the latest renewal; the log says
`renewal_made`, `renewal_confirmed` and, for a stored file the renewal had to leave out, `renewal_problem`. The
spellings are DRAFT (`docs/schema-v1/renewal.md`) until the paper's schema is designated. Every duty on the paper's
list is now in code.

**Gaps that matter to an archive other than Dataverse:** the archive service's own HTTP interface has no route
for creating accounts; the connector does that in process. A connector in another language would need it, with
operator authentication (the connector's operator routes take a bearer secret since 8 October). The bundle is
addressed by the certificate's hash; the address by DOI and version is the connector's `/bundle-of-version`.

**Not yet exercised on a real installation:** restricted deposits (the Terms of Access and Request Access
writes), the snapshot dataset (the setting is off on the test server), and email notices (no mail account).

## 9. Changes to this document

- **2026-12-11, later still.** Renewal under a successor hash function is built: the row in Section 2, Section 8's
  paragraph, and `docs/schema-v1/renewal.md` for the spellings.
- **2026-12-11, later.** A start-over also emails the software contact, so that a person learns of it and not only the log (Section 8).
- **2026-12-11.** The default at the attestation deadline is to start over: the row says so, and Section 8 says
  what the depositor and the operator are told; the wallet is the optional way to pay instead.
- **2026-12-10, in the evening.** The archive's own Bitcoin transaction at the attestation deadline is
  built: its own checklist row, and Section 8 says what an operator does to turn it on (the wallet, the
  funding, the network setting) and how far it has been tried (the address and the balance against the public
  explorer; stand-ins for the rest; no transaction).
- **2026-12-10, later the same day.** The stored chain of Bitcoin block headers is built: its own row in
  the checklist (the renewal row keeps re-timestamping alone), the `/headers` read in Section 4, and
  Section 8 moved it from the duties in no code to the code ahead of the test server.
- **2026-12-10.** Section 8 brought to this date. The keys row and the two paragraphs on keys name the
  signing key's two halves, the seed key and the one-way chain in place of the earlier HMAC secret (the
  receipt's seed proof has been a verifiable random function since 13 October 2026, and every signature
  a pair since December). The connector's test stand-in is described, not named by path.

- **2026-11-02.** The checklist's statuses brought up to date (reissue for cause, the stand-in attestor, the
  snapshot deposit and the ledger counts are built), Section 8 rewritten for the state after the first full run
  on demo through the Certify button, and the website's section for archives written from this document.

- **2026-10-06.** Confidential data (paper 3.5) built: the row above replaces the earlier
  "Restricted files" row. A restricted deposit salts every per-file hash under a salt file inside
  the dataset; the public bundle carries the signed documents, the released estimates with their
  salt and a note of where to ask for the files; held files are declared by hiding commitment with a
  custodian locator; a secure facility signs a custodian statement that the archive verifies
  under its key log; the connector stores the packed files and the evidence as restricted files
  of the dataset and names the custodian in the certificate fields.

- **2026-10-02.** First version, from the paper's list of the archive's duties,
  `docs/design/archive-interface.md`, the connector's and the archive's code and READMEs, and a
  read of every module of both packages on this date.
- **2026-10-05.** The bundle carries every key-log entry that governs a signature in it; the
  checker takes `--root-key` and reads the signing keys from that log; the archive serves its
  root's public key at `/rootkey` and pins it for its own checks.
