# Renewal under a successor hash function

**Status: DRAFT (2026-12-11).** The paper (S8, "Renewal") names the duty: while SHA-256 still
stands, the archive re-timestamps the stored evidence under a successor hash function, so that
a reader after SHA-256 falls can still tie the bytes in hand to a public date. The paper names
no function, no object and no spelling; these are this implementation's, taken on 11 December
2026, and the paper's designated schema will replace them if it says otherwise.

## What a renewal is

A renewal is one signed statement over every object the archive keeps at that moment, each
hashed under the successor function, with a timestamp of the statement's digest under that same
function. Nothing already stored is changed or re-signed: SHA-256 names stay the names, and the
new digests ride beside them in a tree whose root the statement names.

The successor functions admitted are `sha3-256` (the default) and `sha3-512`
(`constants.json` `successor_hashes`). SHA-3 is the standardized function with a construction
unlike SHA-2's (a sponge, not Merkle–Damgård), so a weakness found in SHA-256's construction
does not reach it. An archive renews under the default once a year unless its operator sets
another function or interval (`archive-service renewal-schedule`); a renewal by hand is
`archive-service renew`.

## The leaves and the tree

Every object the archive keeps becomes one record `[kind, name, digest]`:

| kind | the object | name | digest |
|---|---|---|---|
| `document` | a ledger document (D, W, K, P, R: `{statement, signatures}` as `enc` stores it) and each key-log entry | its SHA-256 (the ledger's document hash) | H'(the same bytes) |
| `head` | a signed ledger head (`{statement, signatures}`) | SHA-256 of `enc` of it | H'(the same bytes) |
| `proof` | a confirmed timestamp: a receipt's, a certificate's, a head's, an earlier renewal's | SHA-256 of the proof's bytes | H'(the same bytes) |
| `package` | a packed replication dataset (H(P*)) | H(P*), the store's name | H'(the packed bytes) |
| `blob` | an evidence file: a closure report, a certificate, a manifests file, a transcript, a written file, a capture file, a facility's published Q, seed-sensitivity rows | SHA-256 of the bytes (for a restricted deposit's blob the plain hash, not the salted name it is filed under) | H'(the same bytes) |
| `custody` | a facility's custodian statement (`{statement, signatures}`) | SHA-256 of `enc` of it | H'(the same bytes) |
| `image` | a stored container image | the image file's SHA-256 (`file_sha256`) | H'(the file) |

`H` is SHA-256 and `H'` the successor function. Digests are lowercase hexadecimal of the
function's full length. Pending timestamps are not objects: a later renewal takes them once they
confirm. The records are sorted by `(kind, name)` and deduplicated; the tree is RFC 9162's under
`H'`, with the leaf `H'(0x00 || enc([kind, name, digest]))` and the node `H'(0x01 || left ||
right)`; the statement's `root` is `H'("certified-renewal-v1|" || digits(n) || t)` with `t` the
top hash, the same wrap as the ledger's (`hashing.md`) under the new function and its own
domain string (`constants.json` `merkle_scheme_renewal`).

A stored file that no longer hashes to its name is left out of the renewal and named in the
archive's record of it (the store quarantines it); the renewal goes on with the rest.

## The statement, the ledger line and the timestamp

The statement's keys are in `fields/renewal.json`: `statement_type` `renewal`, the archive
identity and protocol context every signed object carries, `hash` (the function's name),
`record` (`bitcoin`), `time`, `size`, `root`, and `previous`, the ledger document hash of the
renewal before it (null for the first), so the renewals form a chain. The archive signs it with
both halves of its signing key (`signatures.md`), appends it to the ledger as a line of kind `R`
(`fields/ledger-entry.json`), and the next signed head covers it.

The timestamp is of `H'(enc(statement))`, the statement's digest under the successor function.
OpenTimestamps' detached-file header can name only the operations the file format lists, and
none of them is SHA-3, so the timestamp is kept **bare**: the calendar's answer as it serves it,
without the header, read from the digest the statement determines. The archive stores it as
`proofs/renewal-<position>.timestamp` and serves it with the renewal; a reader computes the
digest from the statement, reads the timestamp from it, and judges the climb to the block as for
any other proof. Bitcoin's own hashing stays SHA-256: the renewal is about the archive's
objects, not the public record's; `record` names the record so that a later version can name
another.

## What a bundle carries

A bundle served after a renewal has confirmed carries, for each renewal that covers at least one
of its objects:

    renewals/<position>.json       {"position": n, "statement": ..., "signatures": ...,
                                    "objects": [{"role", "kind", "name", "digest", "index", "path"}, ...]}
    proofs/renewal-<position>.timestamp   the bare timestamp

`position` is the renewal's ledger line. Each object entry names the bundle's object by the
**role** the checker finds it by (`certificate`, `receipt`, `witness`, `superseded receipt`,
`custody`, `keylog entry`, `head <size>`, `receipt proof`, `certificate proof`, `head <size>
proof`, `superseded receipt proof`, `renewal <position> proof`, `package`, `manifests`,
`transcript <i>`, `blob`, `closure report`, `seed sensitivity`, `public estimates`, `container
image`), the leaf's `kind` and `name`, its `digest` under the function, its `index` among the
leaves, and the `path` of sibling digests to the top hash (RFC 9162's inclusion path). The
key-log entry for the key that signed the renewal rides in `keylog.json` with the others. A
restricted deposit's public bundle lists only the objects it carries. The archive attaches the
renewals to confirmed bundles a few per pass; `GET /renewals`, `/renewals/<position>` and
`/renewals/<position>/leaves` serve every renewal whole.

## Part 8.3 of finding 8

A bundle under no renewal passes **8.3** outright: none is required while SHA-256 stands. For
the k-th renewal carried (the first is `8.3a`–`8.3d`, the second `8.4a`–`8.4d`, and so on):

- **a** The statement is well formed and signed under the key its key id names (the key log,
  under the pinned root, or the pinned signing key). `previous` is noted, not judged.
- **b** Every listed object in hand hashes under the function to its leaf's digest and to the
  SHA-256 name the leaf carries, and the leaf's path climbs to the statement's root. An object
  in hand that hashes to something else **fails** the part; an object not in hand (withheld, or
  served apart as a container image is) leaves it **unevaluated** with the count verified; a
  renewal that lists no object of the bundle is unevaluated.
- **c** The timestamp reads from `H'(enc(statement))`. A bare timestamp names no digest of its
  own, so this part shows that it reads at all; whether it is for these bytes is shown by the
  climb from the digest ending in a real block, part d.
- **d** With the stored header chain, the timestamp's attestation reaches the block it names and
  the block's time dates the renewal; without the chain, the height is noted and the part stays
  unevaluated; pending at the calendars is unevaluated, not a failure.

## What it does not cover

The renewal does not re-sign anything, does not change any stored name, and does not touch
Bitcoin's own SHA-256. It is the archive's statement, under a function of its choosing from the
admitted list, that these bytes existed with these digests at this time; what a reader after
SHA-256 falls gains is that the digests under the surviving function, the tree and the
timestamp tie the bytes in hand to the block's date without relying on SHA-256 anywhere but in
the names, which by then are labels, not evidence.
