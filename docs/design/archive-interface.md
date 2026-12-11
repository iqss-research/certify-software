# The archive service's interface

Written 21 September 2026 for part 4, the connector's switch from the earlier signing library
to our archive service (`archive/`, package `archive_service`). The spellings here are ours,
recorded so the connector can be adapted; the paper's Appendix B ("Interface") lists what an
archive must answer, this file says how this one does.

## Two ways to use it

- **In the connector's own process**, as the connector embeds the earlier issuer today:
  `Archive(state_folder)` gives an object with `deposit(request)`, `submit(request)`,
  `run_pass()`, `anchor()`, `publish(certificate_hash, field_contents)`, `snapshot()`,
  `rotate(root, builds)`, `recognize_builds(root, builds)`, `accounts.create(...)`, and the reads
  below as methods. This is the intended deployment: connector plus archive as one service
  beside a Dataverse installation.
- **On its own**, over HTTP: `archive-service serve <state> --port 8910`. JSON bodies; an uploader
  secret in the `Authorization: Bearer <secret>` header on the two writes.

## The routes

| Route | Who | Body | Answer |
|---|---|---|---|
| `POST /deposit` | uploader | `{"package": b64 of pack(P*), "closure_report": b64, "tool_build": [v_tool, h_tool], "predecessor": hex64 or null}` (the archive runs the dependency audit itself to split data from other inputs) | `{"receipt": {"statement", "signature"}, "receipt_hash", "seed", "replayed", "proof": b64 or null}` |
| `POST /submit` | uploader (the depositor's account or one it authorized) | `{"certificate": b64 of enc(rho), "manifests": [M_0 ... M_n] (each a path-sorted array of [path, hash], or an object path -> hash), "transcripts": {"0": b64, ...}, "blobs": {hash: b64, ...}, "custody": {"statement", "signatures": {"ed25519", "mldsa87"}} (a secure facility's statement, both signatures under a custodian the key log lists with both halves; required when the certificate declares facility-held files), "public_estimates": b64 (a restricted deposit's standalone or redacted Q, published beside rho), "seed_sensitivity": b64 (a restricted deposit's per-estimate rows, kept with the restricted evidence)}`; a restricted deposit names each blob by its hiding commitment | `{"certificate_hash", "state", "witness": {"statement", "signature"} or null, "refusal": text or null, "exception_mark"}` |
| `POST /images` | uploader | the exported container image (`docker save`) as the raw body, `Content-Type: application/x-tar`, with its `Content-Length` and the header `X-Image-Id: sha256:<hex>` naming the image as the environment capsule records it (paper S2.1); the archive checks that the file carries that id (the configuration's hash, or the OCI manifest or index digest `index.json` lists) and stores it under it, outside the dataset's size ceiling; sent before the files, since a deposit whose capsule names an image the archive does not hold is refused (vi), as is the seal | `{"image_id", "size", "file_sha256", "public", "received_unix"}` |
| `POST /authorize` | uploader (the depositor's account) | `{"receipt_hash": hex64, "pseudonym": text}`: lets that other account submit the certificate for this receipt (paper S8: a coauthor's, or a reader's who certifies public bytes) | `{"receipt_hash", "authorized": [pseudonyms]}` |
| `POST /accounts` | the operator (`Authorization: Bearer <operator secret>`, set with `archive-service operator-secret`) | `{"pseudonym", "identity_assurance"}` | `{"pseudonym", "secret"}` (the new account's secret, shown once) |
| `POST /publish` | the operator | `{"certificate_hash": hex64, "field_contents": {...}}`: the publication line for a sealed certificate | `{"certificate_hash", "ledger_position"}` |
| `GET /receipt/<receipt_hash>` | anyone | | `{"receipt", "receipt_hash", "proof": b64 or null, "proof_status"}`; a receipt reissued for cause (paper S3.1) is still served, its record carrying `superseded_by` (the replacement's hash) and `superseded_cause` |
| `GET /counters/<receipt_hash>` | anyone | | the landing-page counters (paper S8): for the deposit's uploader, deposits naming the same predecessor, receipts never followed by a witness, receipts superseded for cause, witnessed certificates never followed by a publication; across uploaders, receipts sharing these bytes or a group hash (an empty group's hash not counted); the days since the predecessor deposit |
| `GET /submission/<certificate_hash>` | anyone | | `{"certificate_hash", "state", "refusal", "failed_parts", "exception_mark", "proof", "ledger_position"}` |
| `GET /bundle/<certificate_hash>` | anyone | | the certificate folder as a zip (`application/zip`), in the layout `rulebook verify` reads; its `keylog.json` lists the key-log entries for every key that signed D, W or a head in it (since 5 October 2026); for a restricted deposit (paper S3.5) it carries the public documents, `custody.json` when a facility signed, `estimates.json` (the standalone or redacted Q), `estimates.salt` beside a Q released in full (never beside a redacted one) and `access.json` naming what was withheld, and no `package.pack` or evidence set; the withheld pieces come from `bundles.evidence_zip` for the repository's restricted access |
| `GET /images/<image id>` | anyone | | the stored image's record `{"image_id", "size", "file_sha256", "public", "received_unix"}`; 404 when the archive holds none by that id |
| `GET /image/<image id>` | anyone | | the image archive itself (`application/x-tar`, streamed; `docker load` brings it back), hashed again before it is served; 403 until a deposit that is not restricted names it, since the image is part of the evidence set (paper S3.5, S3.6); the bundle's `container-image.json` names this route |
| `GET /heads`, `GET /heads/<size>` | anyone | | signed heads with their timestamp proofs (b64) |
| `GET /ledger/inclusion/<position>?head=<size>` | anyone | | `{"entry", "path", "head_size"}` |
| `GET /ledger/consistency?from=<size>&to=<size>` | anyone | | `{"from_size", "to_size", "path"}` |
| `GET /keylog` | anyone | | the root-signed key-log entries |
| `GET /snapshot` | anyone | | the signed ledger snapshot `{"statement", "signatures"}` (schema `ledger-snapshot.json`): every leaf with its document, every head with its proof, the key log |
| `GET /pubkey` | anyone | | the signing key as PEM (`text/plain`); a shortcut pin (`rulebook verify --archive-key`) |
| `GET /rootkey` | anyone | | the root's public key as PEM (`text/plain`), the pin the paper asks readers for (`rulebook verify --root-key`); 404 on an archive state that never saw the root since 5 October 2026 |
| `GET /headers` | anyone | | the stored chain of Bitcoin block headers (`docs/schema-v1/headers.md`; paper S8, "How the evidence ages") as one file, `application/octet-stream`: 80-byte records in height order from height 0, only blocks six confirmations deep; what `rulebook verify --headers` reads; 404 while the archive holds none (10 December 2026) |
| `GET /headers?from=<height>&to=<height>` | anyone | | the records of those heights inclusive, clipped at the tip (empty beyond it), at most 50,000 in one answer: for a reader extending a copy |
| `GET /renewals` | anyone | | every renewal under a successor hash function (`docs/schema-v1/renewal.md`; paper S8, "Renewal"), each `{"position", "statement", "signatures", "hash", "record", "time", "size", "root", "previous", "document_hash", "proof" (the bare timestamp, base64), "proof_status", "problems"}` (11 December 2026) |
| `GET /renewals/<position>` | anyone | | one renewal, the same shape; 404 when the ledger line is not a renewal |
| `GET /renewals/<position>/leaves` | anyone | | its leaves, `[[kind, name, digest], ...]` in tree order, for a reader rebuilding the tree |
| `GET /health` | anyone | | `{"archive", "ledger_size", "protocol_version", "signing_key", "retiring_keys", "chain_links_remaining", "oldest_readable_build", "ceilings": {"size_bytes", "entries", "blob_bytes"}, "headers": {"tip_height", "tip_hash", "updated_unix"}, "renewal": {"hash", "interval_seconds", "count", "latest", "next_due_unix"}}`; the ceilings are this archive's own (8 December 2026), what preflight holds the tree to; `headers` is where the stored block-header chain ends (null values while the archive holds none); `renewal` is the successor function and interval in force, how many renewals there are and the latest (11 December 2026) |

Refusals answer `422` with `{"error": "<plain words>"}`; malformed requests `400`; an operator
action without the operator's secret `403`; unknown things `404`. The `receipt_hash` is the
receipt's ledger document hash, `H(enc({"statement": D, "signatures": {...}}))`; the
`certificate_hash` is `H(enc(rho))`.

Since 6 October 2026 the archive also does, on its own at each later pass: a receipt whose proof
confirmed outside the coherence window is reissued for cause once a newer block lets the nonce
rule give a new seed (the replacement names the dead receipt in `supersedes`; a repeat deposit is
served the replacement; a certificate under the dead seed is refused with the replacement named;
the replacement's bundle carries `receipt-superseded.json` and its proof); and a receipt still
without a block twelve hours after issue is, with no attestor (config `attestor` of kind `none`,
the default), reissued for cause at once, the archive starting over (since 11 December 2026; the
pass summary's `reissued` entries carry the cause, `window` or `deadline`), or, with one
(`bitcoin`, the archive's own wallet and transaction, since 10 December 2026; `stand_in` in the
tests), handed to it to pay. `archive-service
serve` runs the later pass and the anchoring itself (`--pass-interval`, `--anchor-interval`).

## The states of a submission

`submitted` (received; the gate passed what it could; the receipt's proof not yet confirmed),
`refused` (a finding failed, named in `failed_parts`), `sealed` (the witness signed, the
certificate's proof pending), `confirmed` (the proof confirmed and the ledger proofs attached
and checked), `failed` (the later pass found a proof or a ledger proof failing; judged again at each pass, so it
heals when the archive repairs its proof). A submission
in `submitted` is sealed by the later pass once the receipt's proof confirms inside the window.

## What the connector does (part 4, built 22 September 2026)

The interface is spelled once, in `archive_service/interface.py`: `deposit_request(body,
secret)` and `submission_request(body, secret)` turn the JSON bodies above into the archive's
requests, `deposit_answer` and `submission_answer` shape the answers, and `public_read(archive,
parts, query)` answers every read by its route. The archive's own HTTP server (`http.py`) and the
connector's handler both call these functions, so the two cannot drift apart. The connector
(`connectors/dataverse/certify_dv/service.py`) runs `Archive(state_folder)` in its own process and:

- **Accounts.** `/register` checks the author's Dataverse token, maps the Dataverse identity
  (`<host>/<account identifier>`, kept in the connector's private store) to a pseudonym
  `uploader-<12 hex>`, makes the archive account once with `accounts.create(pseudonym,
  assurance)` (`orcid` when the login provider is ORCID, else `account`) and mints a fresh secret
  for every later registration with `accounts.add_secret(pseudonym)`. Registrations are filed by
  the hash of the secret. Since 9 October 2026, with a service account configured, the author's
  token is used once (the draft, and the curator role for the service's account on it) and not
  stored; the answer carries `token_kept` and `token_advice`. `POST /publish` (bearer secret)
  publishes the draft on the author's word, once the certificate is sealed.
- **Deposit.** The archive's body with the bearer secret; after the archive has signed, the
  packed bytes go into the draft as one file (`replication-package.pack`; not a zip, so Dataverse
  stores it whole) and Dataverse's fingerprint is checked against `package_hash`. If Dataverse
  cannot store it the connector answers 502 and a repeated deposit replays the receipt.
- **Submit.** The archive's body; the fields are written at once from the archive's records
  (the certificate's `closure.tier`, the archive's own `exception_mark`, the witness when sealed,
  the state), and rewritten by the connector's later pass on every state change while the dataset
  is still a draft. A released version is never edited (Dataverse would open a new draft); the
  archive's record carries the current state.
- **Publish.** A `PostPublishDataset` workflow calls `/published`; the connector reads the
  version's fields and calls `archive.publish(certificate_hash, document)` with the field's
  contents, the mutable state excluded, once per version.
- **The field's contents** (22 children of the block, or the same values in the Notes paragraph):
  the twelve above (`certificateSchemaHash` omitted while the schema hash is null), the state,
  the seed-sensitivity state, coverage and largest movement, and the six counts the paper lists
  (Q records, author-emitted records read from the capture blobs, records excluded as repeated
  identities, artifacts without a registry digest, re-execution coverage `n_c/n`, oversize
  outputs). Multi-valued exception mark with the schema's three marks.
- **Timers.** `serve` runs `run_pass()` every five minutes and `anchor()` every hour; `anchor()` signs a
  head only when the ledger has grown since the last one (a head is never replaced), and the pass
  names each change of a submission's state once, so the connector rewrites fields only on a change.
  Since 10 December 2026 a third timer, `update_headers()` every ten minutes, extends the stored
  block-header chain by a few thousand headers a round (`headers_interval_seconds`); the one-time
  fetch of the whole chain is the operator's `archive-service headers fetch`.

## Open items

Done since (6 October 2026): the operator's routes (`/accounts`, `/publish`) and the connector's
operator routes behind the operator's secret; the reissue for cause; restricted deposits (the
bundle route withholds the evidence set); the authorized-submitter list (`/authorize`); the
landing-page counters (`/counters/<receipt hash>`, shown on the Certify page); the daily snapshot
deposit under a dataset of its own (the connector); the bundle by the dataset's identifier and
version (the connector's `/bundle-of-version`); `archive-service serve` running its own timers.
Since 8 October 2026: the container image stored beside P* by its id and served to readers
(`POST /images`, `GET /image/<id>`, `GET /images/<id>`; the connector carries all three).
Since 10 December 2026: the stored chain of Bitcoin block headers (`archive_service/headers.py`):
fetched from the explorer the archive reads, checked header by header (continuity, the difficulty
rule, the proof of work), read by the archive in place of the explorer for block hashes and times,
kept up to date by a timer, served at `GET /headers` (whole, or a range by height) with its tip on
`/health`; the checker reads it with `rulebook verify --headers FILE --pin-block HASH` and
evaluates 8.2, 9.2, 9.4, 9.5 and the reissue's cause offline (`docs/schema-v1/headers.md`).

Since 10 December 2026, later the same day: the archive's own Bitcoin transaction at the
attestation deadline (`archive_service/attest.py`, `wallet.py`, `blockproof.py`): with the config's
`attestor` of kind `bitcoin` (`archive-service wallet enable --network signet|mainnet`), the
archive holds a single-key wallet under `<state>/keys/`, and twelve hours after a receipt is
issued with no block yet recording its hash it broadcasts a transaction of its own carrying the
hash in an OP_RETURN output, watches it at every pass, replaces it at a higher fee when it lags
(`bump_after_seconds`, under `fee_ceiling_sat_per_vbyte`), and once a block holds it builds the
OpenTimestamps proof from the transaction's bytes and the block's Merkle path and grafts it into
the receipt's stored proof, so the receipt confirms and the seal proceeds as with a calendar's
proof; `wallet address` and `wallet balance` are the operator's commands; the pass summary carries
`attested`, `attestations_replaced`, `attestations_confirmed` and `attestation_problems` (an empty
wallet is named at every pass until funded). How far it has been tried: exercised against the public explorer for the address and the balance (on the signet test network, with an empty wallet) and tested with stand-ins only: no transaction has been made with it, on signet or on Bitcoin; a funded
wallet on Bitcoin itself is the operator's decision.

Since 11 December 2026: the default at the deadline is to start over, as the protocol now has it
(an archive that does not get its block within twelve hours concludes that something went wrong,
and someone is told to start over: the depositor, and the software contact by email, so that a
person learns of it and not only the log; the record of the choice and its wording is in the project's
private log). With no attestor, `later_pass._at_the_deadline` runs `deposit.reissue` at once:
the replacement's `supersedes` carries the dead receipt's hash and null in place of a confirmed
time (DRAFT spelling; `rulebook.objects.receipt` accepts it, finding 9.6 reads it as the deadline
cause: 9.6c and 9.6d unevaluated when no proof is carried, 9.6e judged against the deadline from
the dead receipt's asserted arrival when the stored chain dates a carried proof), the dead receipt
is not stamped afresh, and the pass summary names the pair with the cause `deadline`; the
connector tells the depositor (the reissue notice's deadline wording, the checklist page's
paragraph and refreshing line) and the operator (the log's `receipt_reissued` with its cause and
`archive_started_over`; `/health` `later_pass.last_started_over`). The attestation state `overdue`
of 6 October is gone. With a wallet the archive pays instead, as above.

Since 11 December 2026, later: renewal under a successor hash function (`archive_service/renewal.py`;
`docs/schema-v1/renewal.md`). The later pass makes a renewal when the interval in `archive.json`
`renewal` has passed since the last one (a year by default; `archive-service renewal-schedule` sets
the interval and the function, `renew` makes one by hand with the service stopped): every stored
object hashed under the function (sha3-256 by default, sha3-512 admitted), the records `[kind,
name, digest]` in an RFC 9162 tree under that function, the signed renewal statement appended as a
ledger line of kind `R`, and the statement's digest under the function timestamped as a bare
OpenTimestamps timestamp (`stamp_bare`, `upgrade_bare` on the timestamp service), stamped and
upgraded by the pass like the others. A confirmed bundle is rewritten once per confirmed renewal
that covers it, a few per pass, with `renewals/<position>.json` (the statement and this bundle's
objects with their leaves and paths) and `proofs/renewal-<position>.timestamp`; the checker's part
8.3 (`rulebook/verify/renewal.py`) judges each carried renewal in four parts. The renewals are served
at `GET /renewals` and on `/health`; the connector logs `renewal_made`, `renewal_confirmed` and
`renewal_problem`.

Still open: a
held container image (one a licence forbids depositing, paper S2.1: today such a run must close
without `--image`, since a capsule naming an undeposited image is refused); the image's files in
the artifact manifest and the audit over the image's text files (finding 5.9b stays unevaluated);
a restricted deposit's image served to its approved readers (today it is withheld with the rest of
the evidence set until a deposit that is not restricted names the same image).
