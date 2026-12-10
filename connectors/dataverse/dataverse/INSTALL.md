# Installing certification on a Dataverse installation

Steps for the Dataverse administrator. Nothing here changes Dataverse's code: it uses a metadata
block, an external tool, two workflows and a few settings, all of which Dataverse already
supports. certify-dv runs on its own server (or, for a test, on the same machine) with the
archive service inside it.

## Installations without the block

If the block cannot be installed (no administrator at hand; demo.dataverse.org), the connector
still works. With `certificate_fields_mode` at its default `auto` it asks the installation once
(`GET /api/metadatablocks/certification`); if the block is absent it records the certificate in
fields every Dataverse has: an "Other Identifier" entry (agency "Replication Certificate", value
the certificate's fingerprint), a paragraph in "Notes" carrying the same values as "Label: value"
lines between two marker lines, and a file `replication-certificate.json` in the draft with the
signed receipt and witness, the certificate, the archive's key-log entry and public key, and the
bundle's address. The author's own identifiers and notes are kept. What is lost: the fields are
not protected, they are not separately searchable, and steps 1 to 4 below do not apply (no block,
no button; the publish gate and the publication notice apply to a whole installation and so cannot
be offered piecemeal). The archive's signatures stay the proof either way. Set the mode to `block`
or `standard` to override the detection.

## 0. Run certify-dv

```bash
certify-dv init --out config.json          # then edit dataverse_url and public_url
```

```bash
certify-dv init-archive --config config.json
```

```bash
certify-dv serve --config config.json
```

`public_url` must be reachable from the Dataverse server (for the two workflows) and from
authors' computers (for deposits). Put a reverse proxy with TLS in front. `init-archive` makes
the archive's root key pair and state folder; move the root key's private half offline afterwards.

## 0a. The files shown beside the packed file

By default (`show_files: true`) a deposit also puts each file of the packed replication dataset
into the draft as an ordinary file, in its folder, so the dataset page looks like a dataset and
readers open the code and data where they are. Dataverse is told not to convert them
(`tabIngest` false), hidden entries (names starting with a dot, such as closing's `.certified/`)
are not shown, and nothing is shown when the package has more than `show_files_max_count` files
(400) or more than `show_files_max_bytes` bytes (one gigabyte): then the packed file alone
carries the files, as before. The packed file stays the certified copy. The publish check
refuses a version that shows, at one of those places, a file other than the certified one ("the
file shown at code/analysis.py is not the certified copy; restore it, remove it, or certify
again"); a shown copy the author deleted does not stop publication. A deposit takes one upload
per shown file, so a package of a few hundred files deposits in minutes rather than seconds
(2026-10-29).

## 1. Load the metadata block

```bash
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -H 'Content-type: text/tab-separated-values' \
     -X POST "$SERVER/api/admin/datasetfield/load" --upload-file dataverse/certification-metadata-block.tsv
```

Then update the Solr schema for the new fields (metadata customization guide, "Updating the
Solr Schema"). The block has 25 child fields: the twelve fingerprints, names and lines, the
archive's state, the three seed-sensitivity values, the six counts the paper lists
(captured estimates, author-emitted estimates, estimates excluded as repeated identities,
compiled artifacts without a registry digest, re-execution coverage, oversize outputs), the
two custody fields for confidential data (section 6a), and the spot-check field (how many
sampled items each declared results file reproduced, and how the recorded service calls
answered when re-sent). The
exception mark allows several values (`disclosed-T2`, `unmasked-reseed`, `unhooked-process`).

**Gotcha seen on 21 September 2026:** if a field's declaration changes after documents carrying
it were indexed (then: `certificateReceiptLine` and `certificateWitnessLine` became multi-valued
when the `certificate` compound did; now: the exception mark becomes multi-valued and ten fields
are new), Solr refuses every later document with that field ("cannot change field … from doc
values type=NUMERIC to SORTED_NUMERIC"), and certified datasets silently vanish from search and
listings while their pages still open by direct link. Emptying the index is not enough: the
running core keeps the old definition in memory. Cure, in this order: delete all documents
(`POST /solr/collection1/update?commit=true` with `<delete><query>*:*</query></delete>`),
reload the core (`/solr/admin/cores?action=RELOAD&core=collection1`), then reindex
(`GET /api/admin/index` with the admin token) and confirm `GET /api/search?q=*&type=dataset`
counts the published datasets. After loading or changing the block on any installation, run that
search count as a check.

## 2. Enable the block on the collections that will hold certified datasets (recommended, not required)

```bash
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X POST "$SERVER/api/dataverses/$ALIAS/metadatablocks" \
     -H 'Content-type: application/json' -d '["citation","certification"]'
```

On Dataverse 6.12.1 the service's writes go through, and the dataset page shows the Replication
Certificate panel, whether or not the dataset's collection lists the block (seen 29 October 2026 on a
dataset in a collection with the citation block alone); the collection's list governs the edit form,
which a protected block never appears in. Enabling the block on the root collection, from which the
others inherit their fields unless they chose their own, keeps the collection settings honest and is
the simplest choice; a collection with its own field list ticks "Replication Certificate" in its
metadata settings. Nothing breaks for an author whose collection has not: on 6.12.1 the author's own
edits of the dataset's metadata in Dataverse's form left the 21 written certificate values intact
(29 October 2026), so the fields need no collection setting at all, only steps 1 and 3.

## 3. Protect the block so only the service can write it

On the Dataverse server:

```bash
./asadmin create-jvm-options '-Ddataverse.metadata.block-system-metadata-keys.certification=<long random key>'
```

Put the same key in certify-dv's `config.json` as `system_metadata_key`. Per the Dataverse guide
the fields then disappear from the edit forms; they appear, read-only, on the dataset page once the
service has written them (seen on the local installation). A write without the key is refused
with 403 (verified).

## 4. Register the external tool (the Certify button)

```bash
curl -s "$CERTIFY_DV/manifest.json" > certify-tool.json
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X POST -H 'Content-type: application/json' \
     "$SERVER/api/admin/externalTools" --upload-file certify-tool.json
```

It is a dataset-level "configure" tool: users with edit rights see it under Edit Dataset on a draft.

## 5. Set the two workflows

The gate, before a version publishes, and the publication notice, after:

```bash
curl -s "$CERTIFY_DV/workflow.json" > certify-gate.json
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X POST -H 'Content-type: application/json' \
     "$SERVER/api/admin/workflows" --upload-file certify-gate.json          # note the returned id
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X PUT "$SERVER/api/admin/workflows/default/PrePublishDataset" -d $GATE_ID
```

```bash
curl -s "$CERTIFY_DV/publication-workflow.json" > certify-publication.json
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X POST -H 'Content-type: application/json' \
     "$SERVER/api/admin/workflows" --upload-file certify-publication.json   # note the returned id
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X PUT "$SERVER/api/admin/workflows/default/PostPublishDataset" -d $PUBLICATION_ID
```

```bash
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X PUT "$SERVER/api/admin/workflows/ip-whitelist" -d "<certify-dv's IP>"
```

The last line matters: Dataverse accepts a workflow's answer only from addresses on that list
(default: localhost). If certify-dv runs on another machine, its address has to be added. With
the gate in place, every publish in the installation waits for certify-dv's answer. A dataset
that never registered with the service and carries no certificate fields gets "OK: no
certification claimed; published without a certificate", so publishing elsewhere in the
installation goes on as before; `gate_unregistered` set to `"fail"` in `config.json` makes the
installation publish certified versions only (the Dataverse team's call; the paper constrains
only versions that link a certificate). The publication notice's answer never blocks anything:
the version is already released when it runs. When it passes, that answer carries the dataset's
citation and the contact addresses, so whoever reads the workflow's record sees them; whether
the depositor sees the text is for the first live installation to show.
The notice answers OK for a dataset the service never saw (nothing to record, and it reads nothing
for it), for a version it cannot read at that moment (the pass records the publication within the
hour), and for a version still in draft, which happens when the two triggers are crossed: the notice
set as the PrePublishDataset default and the gate as the PostPublishDataset default, or the gate not
set at all. Seen on demo.dataverse.org on 30 October 2026, where the first publication after the
installation called the notice before the release and the gate never; the notice then records
nothing and its answer says which trigger it belongs to. The gate, for its part, lets through a
dataset the service never saw even when the service's account may not read its draft.

## 5a. The sentence depositors see when they publish (optional)

Dataverse can show a sentence of the installation's choosing in the publish dialog
(`:DatasetPublishPopupCustomText`; with `:DatasetPublishPopupCustomTextOnAllVersions` set to
`true` it shows on every version, not only the first). A draft, for the installation's
administrator to settle, since every depositor in the installation reads it:

> Publishing asks the replication-certification service whether this version carries a sealed
> certificate for exactly these files. A dataset that never asked for certification publishes as
> before. If the service refuses, the reason is on the dataset's Certify page.

```bash
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X PUT "$SERVER/api/admin/settings/:DatasetPublishPopupCustomText" \
     -d "Publishing asks the replication-certification service whether this version carries a sealed certificate for exactly these files. A dataset that never asked for certification publishes as before. If the service refuses, the reason is on the dataset's Certify page."
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X PUT "$SERVER/api/admin/settings/:DatasetPublishPopupCustomTextOnAllVersions" -d true
```

## Notes from the first installation (Dataverse 6.11 in containers, 14 September 2026)

- Dataverse by default unpacks an uploaded zip into its files. The packed replication file
  (`pack(P*)`) is not a zip, so it is stored whole; certify-dv checks the stored file's SHA-256
  against the receipt before it proceeds.
- When the gate refuses, Dataverse sends the depositor a generic "workflow failure"
  notification without the reason; the reason is on the service's status page and on the Certify
  tool page for that dataset.
- The `certificate` compound field is declared multiple-valued in the block because the
  metadata-edit API does not replace a filled single-valued compound field; the service always
  writes exactly one value.
- When Dataverse runs in a container, it reaches the service through `host.docker.internal`; set
  `service_url_for_dataverse` in `config.json` accordingly, and whitelist the container network's
  gateway address for the workflow answers.
- The publish call returns at once with `WORKFLOW_IN_PROGRESS`; the version is released a few
  seconds later if the gate answers OK.
- Brought up to date on 22 September 2026 (the 22-field block, both workflows, the new Certify
  button, the Solr schema); the first run through the new connector went through on it.
- A child field marked required in the block is demanded by Dataverse as soon as any other
  child of the compound is filled ("Validation Failed: ... is required if you choose to enter a
  value in any of the optional ... fields"). The schema fingerprint is therefore optional in
  the TSV: it stays empty until the paper's authors print the schema's hash.
- The Dataverse team's `update-fields.sh` could not write its file inside a throw-away
  container (permission denied on the copied file). The same edit is small: replace the lines
  between `SCHEMA-FIELDS::BEGIN` and `::END` with the `<field>` lines of
  `/api/admin/index/solr/schema`, and those between `SCHEMA-COPY-FIELDS::BEGIN` and `::END` with
  its `<copyField>` lines, copy the file into the container as the live schema and the template,
  then the cure above (empty, reload, reindex).

## 6. The checksum setting

```bash
curl -H "X-Dataverse-key:$ADMIN_TOKEN" -X PUT -d SHA-256 "$SERVER/api/admin/settings/:FileFixityChecksumAlgorithm"
```

so the gate can compare fingerprints without downloading the file. Tabular ingest is switched
off per file by the service (`tabIngest: false`), so no global ingest setting is needed.

## 6a. Confidential data (paper 3.5)

Nothing to install. When an author certifies a restricted deposit (the author's program adds the
salt file `certified_salt.bin` to the replication files), the service uploads the packed file as
a restricted file, writes the version's Terms of Access, turns Request Access on, and, once the
certificate is sealed, uploads the certified run's evidence as a second restricted file
(`replication-certificate-evidence.pack`, a packed tree, since Dataverse unpacks a zip). The
dataset's owner approves readers as for any restricted file. For licensed data the author holds,
the author uploads the data's salt file (`held-salt.bin`) as a restricted file as well; the Terms
of Access the service writes say so. The certificate fields name the custodian of held files and,
for a secure facility, the date until which it keeps them (two of the block's 25 child fields).

The publish check reads the restricted packed file with the service account's token (or the
author's stored token) when the installation's checksum algorithm is not SHA-256; with SHA-256
(section 6) it compares the stored checksum and downloads nothing.

A dataset that never registered with the service and carries no certificate fields publishes as
it always did ("OK: no certification claimed"); set `gate_unregistered` to `"fail"` in
`config.json` to require a certificate for every publication.

## 7. A service account (recommended)

Create a Dataverse account for the service and put its API token in `config.json` as
`service_api_token`. With it, a registration uses the author's token once: to create the draft
(or open the existing one) and to make the service's account a curator of that draft; the token
is then forgotten, the registration's answer tells the author to recreate it, and everything
after (the packed file, the fields, the evidence, the held salt file, publishing on the author's
word through `POST /publish`) is done with the service's account. The account needs no rights of
its own in the collections: the author's grant gives it each draft. Without it, certify-dv keeps
the author's token until publication and tells the author to recreate it afterwards.

The author's account must hold a role on the draft that may assign roles (Curator or Admin).
Whether a dataset's creator gets one is the collection's setting for people who add datasets;
where it gives them only Contributor, the registration is refused ("Dataverse would not let the
service's account work on dataset …: User @… is not permitted to perform requested action",
seen on a fresh 6.12.1 whose root collection gave new accounts the Dataverse + Dataset Creator
role, 28 October 2026). Set the collection's role for dataset creators to Curator, or give the
depositors that role on the collection.

## 7a. The operator's secret

The service's own operator routes, `/admin/sync/<receipt hash>`, `/admin/pass` and `/events`,
answer only a request carrying `Authorization: Bearer <operator_secret>`, the secret set as
`operator_secret` in `config.json` (sixteen characters or more; the file must be readable by the
service's account alone). Without the setting they refuse, so a service that forgot it is closed,
not open.

## 7b. The ledger snapshot's dataset (recommended)

The paper asks the archive to deposit a signed snapshot of its whole ledger at least daily as an
ordinary archival object under its own DOI and version, so that a copy held outside the archive
survives it (Appendix S8). Create a dataset for it in the installation, under the service's
account, and set its identifier as `snapshot_dataset_pid` in `config.json` (with
`service_api_token`, section 7). Once a day the service adds the file
`ledger-snapshot-<date>.json`, adds the root's public key `archive-root-key.pem` the first time,
and publishes a new version (major the first time, minor afterwards). Other archives are
welcome to keep copies of the published files; a reader's `rulebook verify` can take the newest
snapshot's head as its reference head (finding 10). `snapshot_interval_seconds` changes the
interval; the publish check lets the snapshot dataset through as any dataset that never asked
for certification.

## 8. Email notices to authors (optional)

The seal comes one to a few hours after the author submits, once the receipt's public timestamp
confirms, and many authors will have closed everything by then. With a mail server in the
settings, the service emails the author when the later pass seals the certificate ("ready to
publish", with the dataset's formal citation and the sentence for the paper) or finds a later
check failing, once per change, at the address of the author's Dataverse account (an author registers with `"notify": false` to get none). Set, in the
service's settings file (readable by the service's account alone, since it holds the password):

```json
"smtp_host": "smtp.example.edu", "smtp_port": 587, "smtp_from": "certify@example.edu",
"smtp_user": "certify@example.edu", "smtp_password": "..."
```

Port 465 is encrypted from the start; any other port is upgraded with STARTTLS; the service
never sends unencrypted. Without `smtp_host` no notice is sent. The event log records
`notice_sent` or `notice_failed`, never the address.

An email must have no dead end (1 October 2026). Three more settings name where an
author turns with a question; every notice ends with them, the Certify page shows them, and a
reply to a notice goes to the software contact (the email's Reply-To), so the sending account
only sends and nobody has to watch its mailbox:

```json
"contact_software": "certify-help@example.edu",
"contact_dataverse": "support@dataverse.example.edu",
"website_url": "https://certify.iq.harvard.edu/"
```

## The same steps by command

```bash
DATAVERSE_ADMIN_TOKEN=... certify-dv install --config config.json --collection $ALIAS --whitelist-ip <certify-dv's IP>
```

does 1, 2, 4 and 5 and prints 3 and 6, which have no API.
