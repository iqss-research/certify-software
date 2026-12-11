# certify-dv

The Dataverse side of the replication-certificate archive described in King, Xu and Yang,
*Replication Certification at Publication: Checkable by Anyone, Anywhere, in Seconds, Forever*
(Appendix B). Everything it runs is in this repository: the rule book (`core/`, package
`rulebook`), the archive service (`archive/`, package `archive_service`), the shared connector
pieces (`connectors/shared/`, package `certify_shared`) and the author's program (`author/`,
package `author_program`, command `certify`) that speaks to it. A Dataverse administrator's
steps are in `dataverse/INSTALL.md`.

## What it is

One service between three parties. The archive runs inside it.

```
author's program (certify)  ---->  certify-dv  ---->  archive service, in the same process:
close, deposit, run, submit         (this program)     receipt and seed, gate and witness,
                                        |              ledger and heads, publication line
                                        v
                              a Dataverse installation
                              draft dataset: the packed file, the Replication Certificate fields

Dataverse, before publishing  ---->  certify-dv /gate       ---->  "OK ..." or "FAIL: reason"
Dataverse, after publishing   ---->  certify-dv /published  ---->  the archive's publication line
```

The author's program talks to certify-dv exactly as it would talk to the archive on its own
(`docs/design/archive-interface.md`): the same two writes with the uploader secret as a bearer
token, the same public reads. certify-dv adds what has to happen in Dataverse around them.

| The author's program calls | certify-dv does, around the archive's own work |
|---|---|
| `POST /deposit` with `pack(P*)` and the closure report | the archive signs the receipt with the seed and appends its ledger line; certify-dv stores the same bytes in the author's draft as one file (`replication-package.pack`, not a zip, conversion off) and checks Dataverse's fingerprint against the receipt's `package_hash`; within the limits it also stores each file of the pack as an ordinary file in its folder, for reading |
| `POST /images` with the exported container image as the raw body (`X-Image-Id` naming it as the capsule does) | the archive stores it by its id (paper S2.1); `certify deposit` sends it before the files |
| `POST /submit` with the certificate and its evidence | the archive runs the gate and, once the receipt's timestamp has confirmed, signs the witness; certify-dv writes the Replication Certificate fields on the draft from the archive's own records, and rewrites them when the state changes while the dataset is still a draft; for a restricted deposit it also stores the certified run's evidence in the draft as one restricted packed file (`replication-certificate-evidence.pack`) once the certificate is sealed |
| any `GET` the archive answers (`/receipt/<hash>`, `/submission/<hash>`, `/bundle/<hash>`, `/image/<id>`, `/images/<id>`, `/heads`, `/keylog`, `/snapshot`, `/pubkey`, `/rootkey`, `/headers` and `/headers?from=&to=`, the stored chain of Bitcoin block headers) | serves it at this one address, so readers reach the archive's public material where the dataset points |
| `GET /files/<receipt hash>`, `/files/<receipt hash>/<path>`, `/files/<receipt hash>.zip` | a sealed deposit's files with a word on each and the README, one file, or all of them as an ordinary zip (`files_page.py`, 12 November 2026); never for a restricted deposit; served as text, images or bytes to download, never as a page; unpacked once into `<state>/files/` and forgotten after thirty days without a visit |

And three things nobody calls but Dataverse:

* `POST /gate`: Dataverse's pre-publish workflow asks before a version publishes. certify-dv
  checks that a sealed or confirmed certificate exists for the dataset, that the packed file in
  the version has exactly the certified fingerprint, and that the fields name that file and that
  certificate. It answers "OK …" or "FAIL: …" on Dataverse's workflow endpoint. A FAIL blocks
  publishing.
* `POST /published`: Dataverse's post-publish workflow says a version was published. certify-dv
  asks the archive to append the publication line (kind P) for the certificate the version
  carries; its document is the field's contents, the mutable state excluded.
* `GET /tool`: the page Dataverse opens when an author clicks **Certify** on a draft (the
  external tool). It shows the checklist for that dataset.

Authors register once: `POST /register` with their Dataverse API token and a draft (or a
collection, and certify-dv creates the draft). certify-dv checks the token with Dataverse,
records what kind of login it is (account or ORCID), makes the author's account in the archive
under a stable pseudonym (the receipt names the pseudonym, never the Dataverse identity) and
returns a fresh uploader secret. A returning author keeps the pseudonym and gets a new secret.
From then on the author's program uses certify-dv's address and that secret.

## Install and run

Python 3.12 or newer (built and tested on 3.13.7). From this folder, with `core/`, `archive/`,
`author/` and `connectors/shared/` beside it:

```bash
python3 -m venv .venv && ./.venv/bin/python -m pip install -r requirements.txt -e .
```

```bash
./.venv/bin/certify-dv init --out config.json
```

Edit `config.json` (`dataverse_url`, `public_url`, `system_metadata_key`, `service_api_token`;
`stand_in_sources: true` for a local trial that must not touch Bitcoin or the calendars), then
make the archive and serve:

```bash
./.venv/bin/certify-dv init-archive --config config.json
```

```bash
./.venv/bin/certify-dv serve --config config.json
```

`init-archive` writes the root key pair (move its private half offline once the archive runs)
and the archive's state folder, and recognizes the author's program installed here as the one
build the archive accepts (`--build VERSION HASH` for others). `serve` also runs the archive's
later pass every five minutes and signs a ledger head every hour.

Every change to the author's program is a new build: its fingerprint (`certify build`) changes,
and the archive refuses it until it is recognized. After such a change, run

```bash
./.venv/bin/certify-dv recognize-build --config config.json
```

and restart `serve`. Earlier builds stay recognized for their own time, so old receipts keep
their standing. A tester's fresh install from the same code hashes to the same fingerprint.

Then, as an author:

```bash
DATAVERSE_API_TOKEN=... ./.venv/bin/certify-dv register --config config.json --collection <alias> --title "Replication data for ..."
```

which prints the archive address and the uploader secret to give the author's program. As the
Dataverse administrator, see `dataverse/INSTALL.md`.

Python from python.org has no root certificates on macOS until "Install Certificates.command"
is run; `serve` works around this with the `truststore` package when it is installed.

Registrations hold an author's Dataverse API token, in a file readable only by the service's
user, only where the service has no account of its own (`service_api_token`); with one, the token
is used once at registration and forgotten. The operator routes (`/admin/sync`, `/admin/pass`,
`/events`) need the operator's secret (`operator_secret` in `config.json`, sent as `Authorization:
Bearer`; unset, they refuse). The service speaks plain HTTP; a reverse proxy adds TLS. Its own
records are JSON files, not a database.

## Settings (config.json)

| setting | meaning |
|---|---|
| `dataverse_url`, `dataverse_public_url` | the Dataverse installation's API address, and the address people open in a browser when that differs |
| `public_url`, `service_url_for_dataverse` | the address at which the author's program reaches certify-dv, and the one Dataverse's server calls when that differs (containers) |
| `archive_name`, `archive_state_dir`, `root_key_dir` | the archive inside this process: its name on receipts, its state folder, the root key's folder |
| `recognized_builds` | `[version, hash]` pairs the archive accepts; empty means the author's program installed here |
| `stand_in_sources`, `pulse_url` | no live source (local trials only); an Esplora-style block explorer for the pulse |
| `pass_interval_seconds`, `anchor_interval_seconds`, `headers_interval_seconds` | how often `serve` runs the later pass, signs a head, and extends the archive's stored chain of Bitcoin block headers (a few thousand headers a round; `archive-service headers fetch` for the one-time fetch) |
| `metadata_block`, `certificate_fields_mode`, `system_metadata_key` | the certificate block, `auto`/`block`/`standard`, and the block's key (sent as the `mdkey.<block>` header) |
| `service_api_token` | a Dataverse API token for the service's own account, used to read datasets at publish time and write fields; without it the author's stored token is used |
| `package_filename` | the file name of the packed replication dataset in the draft |
| `show_files`, `show_files_max_count`, `show_files_max_bytes` | show the author's files beneath the packed file at deposit, grouped by kind (the README at the top; code/, data/, results/, support/) (on by default), within these limits on their count (400) and their bytes (one gigabyte); each copy's description says what the file is (`file_roles.py`, `descriptions.py`); the publish check keeps the shown copies true to the certified bytes (`loose_files.py`) |
| `gate_callback_delay_seconds`, `gate_callback_retries` | how the workflow answers are delivered |
| `release_poll_seconds`, `release_watch_seconds`, `release_check_seconds`, `release_check_batch` | after `certify publish`, how often and for how long the service watches Dataverse for the released version; and, for a version the author released with Dataverse's own Publish button on an installation without the workflows, how often the pass looks at each dataset with a sealed certificate and no recorded publication (an hour) and at how many per pass (25) (`releases.py`) |
| `smtp_host`, `smtp_port`, `smtp_user`, `smtp_password`, `smtp_from` | the sending mail account for the notices (the seal, a failed later check); no host means no notices; port 465 is encrypted from the start, other ports use STARTTLS |
| `contact_software`, `contact_dataverse`, `website_url` | where an author turns with a question: the software's contact (also the notices' Reply-To), the installation's contact, the project's page; every notice names them |
| `ca_file` | a certificate bundle for https when the system store will not do (containers) |
| `operator_secret` | the secret the operator's routes (`/admin/*`, `/events`) require as `Authorization: Bearer`; unset, they refuse |
| `snapshot_dataset_pid`, `snapshot_interval_seconds` | the dataset in which the archive's signed ledger snapshot is deposited once a day as a new file and version, with the root's public key once (paper S8); needs `service_api_token`; unset means no snapshot deposits |

## How this maps to the paper's archive duties (Appendix B)

| duty | where it happens |
|---|---|
| hash what arrives, never trust the author's fingerprint | `archive_service.deposit`; certify-dv stores exactly those bytes in Dataverse and refuses if Dataverse's fingerprint differs |
| refuse an unrecognized software build | `archive_service.keylog` (the recognized builds of the key log) |
| sign the receipt D, write the ledger line, timestamp H(enc(D)), issue the seed | `archive_service.deposit` |
| one certificate per receipt; findings 1 to 6 and 9 before W; sign W; second ledger line; five states | `archive_service.seal` and `later_pass` |
| store P* as one opaque file exempt from ingest | certify-dv → Dataverse draft, `tabIngest: false`, no wrapper |
| store the certificate and evidence, readable with no login | the archive's bundle, served at certify-dv's `/bundle/<hash>` |
| write the certificate fields on the version; depositors cannot edit them; recompute the exception mark | certify-dv → Dataverse, system metadata block, from the archive's records |
| publish gate: D must name this version's packed file | certify-dv `/gate` + the pre-publish workflow |
| the publication line P at publication | certify-dv `/published` + the post-publish workflow → `Archive.publish` |
| hourly signed ledger heads, timestamped; the signed snapshot | `Archive.anchor` on certify-dv's timer; `/snapshot` |
| restricted files (paper S3.5): the dataset and the evidence served to approved readers only, the certificate public, the published estimates beside it | certify-dv stores both as restricted files of the dataset and writes its Terms of Access; the archive's `/bundle/<hash>` serves the public documents, `estimates.json` with its salt, and `access.json` naming where to ask; the custodian fields from the facility's statement or the held-file declarations |
| the daily ledger snapshot under a DOI, the root's public key beside it | `snapshot_dataset_pid`: a new version of that dataset each day (section 7b of INSTALL.md) |
| the landing page's ledger counts | the archive's `/counters/<receipt hash>`, shown on the Certify page as "The record" |
| reissue for cause; the attestation deadline | `archive_service.deposit.reissue`; `attest.py`, a stand-in until an operator provides a wallet |
| a publication nobody reported (an installation without the workflows) | `releases.py`: each pass looks at a few datasets with an unrecorded publication and records a released version once |
| not yet: renewal under a successor hash, the stored block-header chain | — |

## What an installation decides

1. How certify-dv reads the draft at publish time: a service account token, or the signed URLs
   Dataverse issues to external tools (the Certify button; the author's token never reaches the
   service). Both verified on demo.dataverse.org; the button route end to end on 2 November 2026.
   A dataset that came through the button is read with the button's permission, since the
   service's account holds no role on such a draft; a signed URL travels without the service's key.
2. Both workflow answers must come from an IP address on `:WorkflowsAdminIpWhitelist`.
3. `:FileFixityChecksumAlgorithm` set to SHA-256 lets the gate compare checksums without
   downloading the file.
4. The Solr schema must be updated after loading the block, which now has 25 child fields.
5. With the gate in place every publish in the installation waits for certify-dv's answer. The
   service answers "OK: no certification claimed" for a dataset that never registered with it and
   carries no certificate fields (the paper constrains only versions that link a certificate), and
   FAIL for one that registered or claims a certificate but has none sealed; the setting
   `gate_unregistered` ("ok", the default, or "fail") lets an installation require certification
   of every publication instead.
6. Confidential data (paper 3.5): a restricted deposit's packed file and evidence are restricted
   files of the dataset, with the version's Terms of Access written by the service and Request
   Access on, so the dataset's owner approves readers through Dataverse's own access requests;
   the service does this through the dataset-version update and `allowAccessRequest` calls of the
   API, which have not yet been exercised against a real installation. For licensed data the author
   holds, the author uploads the salt file (`held-salt.bin`) as a restricted file; the certificate
   fields name the custodian (a facility, or the author) with the data's source and version, and
   a facility's retention date.


## Files

```
certify_dv/
  __main__.py            command line: init, init-archive, serve, register, install, status, events, pass, anchor
  service.py             the service: registration, deposit and submission around the archive, the pass, the two workflow answers, the reads
  handler.py             the routes over HTTP
  limits.py              the one request-size rule: a request larger than the limit is refused before it is read
  access.py              how one draft is touched: a token or the tool's signed URLs
  dataverse.py           the Dataverse API calls used
  config.py              settings; the mail sender and the contacts made from them
  tls.py                 the system certificate store for https
  errors.py              the service's error
  intake.py              the author's form, as the website spells it, rendered on the Certify page with the dataset filled in
  pages.py               the index page and the Certify page
  workflows.py           the gate and publication workflows, the tool manifest, answering a paused step
  verdicts.py            the gate's verdict before publishing, the publication line after
  releases.py            noticing a release nobody reported, on an installation without the workflows
  fields_writer.py       writing the fields onto the draft from the archive's records; the certificate file in standard mode
  certificate_fields.py  the Replication Certificate fields as Dataverse stores them: the block's shape and the standard shape (the values come from the shared package)
  lookups.py             a file's fingerprint as Dataverse holds it; the certified file in a version, read with it
  lookup.py              the certification look-up: a journal or a reader asks whether a dataset's certificate exists
  confidential.py        the Dataverse side of confidential data: restricted files, terms of access, the custodian's two fields
  citation.py            the label the draft will carry once published, the first author's family name, the certified citation composed from Dataverse's
  loose_files.py         the author's files shown beneath the packed file at deposit, grouped by kind
  file_roles.py          what each file of a packed replication dataset is, in a few words
  descriptions.py        the words written into Dataverse's file descriptions
  files_page.py          a sealed deposit's files at the service's own address, to read or download
dataverse/
  certification-metadata-block.tsv   the metadata block to load (25 child fields)
  INSTALL.md                          the administrator's steps
scripts/reader_verify.py               the reader's check: dataset page -> bundle -> packed file -> pinned key -> the checker's verdict
```

What does not depend on Dataverse lives in the shared package (`connectors/shared/`, `certify_shared`):
the certificate field's values and the publication document, the certified citation, the notices
and the mail sender, the watcher, the connector's records (`store`), the uploader accounts, the
shared look-ups and the evidence reads. The connector imports them; a second connector would too.

`scripts/reader_verify.py --pid <persistent id>` is what a stranger does after publication: it
reads the certificate fields from the public dataset, downloads the bundle from the archive and
the packed file from Dataverse, pins the archive's key, fetches the archive's newest head with a
consistency proof, and runs the checker (`rulebook verify`) on the bundle against that packed file.
