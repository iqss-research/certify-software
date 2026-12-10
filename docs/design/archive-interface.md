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
| `GET /health` | anyone | | `{"archive", "ledger_size", "protocol_version", "signing_key", "retiring_keys", "chain_links_remaining", "oldest_readable_build", "ceilings": {"size_bytes", "entries", "blob_bytes"}}`; the ceilings are this archive's own (8 December 2026), what preflight holds the tree to |

Refusals answer `422` with `{"error": "<plain words>"}`; malformed requests `400`; an operator
action without the operator's secret `403`; unknown things `404`. The `receipt_hash` is the
receipt's ledger document hash, `H(enc({"statement": D, "signatures": {...}}))`; the
`certificate_hash` is `H(enc(rho))`.

Since 6 October 2026 the archive also does, on its own at each later pass: a receipt whose proof
confirmed outside the coherence window is reissued for cause once a newer block lets the nonce
rule give a new seed (the replacement names the dead receipt in `supersedes`; a repeat deposit is
served the replacement; a certificate under the dead seed is refused with the replacement named;
the replacement's bundle carries `receipt-superseded.json` and its proof); and a receipt pending
twelve hours after issue is handed to the archive's attestor (config `attestor`, `stand_in` or
`none`; a real one needs a funded wallet) or recorded as overdue for the operator. `archive-service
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

## Open items

Done since (6 October 2026): the operator's routes (`/accounts`, `/publish`) and the connector's
operator routes behind the operator's secret; the reissue for cause; restricted deposits (the
bundle route withholds the evidence set); the authorized-submitter list (`/authorize`); the
landing-page counters (`/counters/<receipt hash>`, shown on the Certify page); the daily snapshot
deposit under a dataset of its own (the connector); the bundle by the dataset's identifier and
version (the connector's `/bundle-of-version`); `archive-service serve` running its own timers.
Since 8 October 2026: the container image stored beside P* by its id and served to readers
(`POST /images`, `GET /image/<id>`, `GET /images/<id>`; the connector carries all three).

Still open: the archive's own Bitcoin transaction at the attestation deadline needs a funded
wallet (the deadline is detected and recorded; `attest.py` names the duty and takes a stand-in);
the stored chain of Bitcoin block headers for the offline check, which needs a node or a headers
dump; re-timestamping under a successor hash as the cryptography ages (paper S8, "Renewal"); a
held container image (one a licence forbids depositing, paper S2.1: today such a run must close
without `--image`, since a capsule naming an undeposited image is refused); the image's files in
the artifact manifest and the audit over the image's text files (finding 5.9b stays unevaluated);
a restricted deposit's image served to its approved readers (today it is withheld with the rest of
the evidence set until a deposit that is not restricted names the same image).
