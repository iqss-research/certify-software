# Spellings inside the hash constructions
STATUS: EXTRACTED from the paper (2026-10-26, later: the reseed tail of a request that is not a whole number is the hash of its spelling, DRAFT-3; re-synced 2026-10-26: the seed from the verifiable random function, per constants.json seed_rule DRAFT-5, after the memo's item 1; 2026-09-04: archive-issued seed restored; RFC 6962 tree stated as such).

Domain strings: every one ends in a single vertical bar that appears
nowhere else in it (Lambda "certified-runtime-seed-v1|", Sigma
"certified-merkle-v1|", manifest "certified-manifest-v1|", reseed
"certified-reseed-v1|", ledger "certified-ledger-v1|"); the schema fixes
the complete list, one per construction.

Group hash h_G (paper sm:close): one line per file = path, one ASCII
space (0x20), the 64-char lowercase hex of H(file bytes); lines sorted
by path as bytes; joined with one newline (0x0a) after every line
except the last; an empty group hashes the empty byte run.  For a
restricted deposit the per-file hash is H(salt || bytes) with
salt = HMAC-SHA256(R, path), R the 32-byte salt file of group u.

Salting of hashed things that are not files of P* (restricted deposits,
2026-10-09): a transcript is salted under the name transcripts/step-<i>.txt,
the startup hook's record file under hook-records.jsonl, and the standalone
Q under estimates.json; a blob of the evidence set is named by its manifest
entry, so by its salted hash; a declared dependency's hash is taken at the
file's placed path under the dependency root, so it equals the file's entry
in M_0; a held file's hash is H(HMAC(R2, ".certified/deps/" + path) || bytes)
under the second salt file R2, whose own hash P* declares in
.certified/held-salt.sha256. A redacted Q's withheld value is the text
redacted:<hex64>, hex64 = H(salt || value text), salt = HMAC-SHA256(R,
"<script>\n<position>\n<field>"), the field named coefficients/<name>,
standard_errors/<name> or sample_size.

Merkle root: H(Sigma || n || t), n the leaf count as decimal ASCII
with no leading zeros (0 is "0"), t the 32-byte top hash; unambiguous
because t is fixed-length.  The tree is RFC 9162's exactly (RFC 6962's, which it replaced without changing the tree or its proofs; 2026-11-07): leaves
H(0x00 || enc(record)), interior nodes H(0x01 || a || b), leftover
promoted (equivalently: split at the largest power of two below n);
RFC 9162 inclusion and consistency proofs (section 2.1) apply to t unchanged.
The ledger's tree uses the same rule over ledger-entry.json leaves,
wrapped under its own string certified-ledger-v1|.

Manifest leaf (domain string certified-manifest-v1|): entries
path-sorted; each leaf = H(0x00 || enc([path, hash])) with the pair as
a two-element JSON array of strings, hash in lowercase hex (salted for
restricted deposits as above).

Q sequence: each record's enc followed by one newline (0x0a), records
in run order, read from the per-step capture files (constants.json
capture_file_path) in step order; the empty sequence is the empty
byte run.  Numbers inside a record are C99 hex-float strings.

Seed (paper sm:deposit, sm:binding; S3.1, S7.2):
  (nu, phi) = VRF( k_seed,priv, enc(gamma) ),   gamma per fields/gamma.json
  s  = 1 + ( BE64( H( Lambda || nu )[0..7] ) mod (2^31-1) ),
Lambda "certified-runtime-seed-v1|" as ASCII, nu as the 64 raw bytes of
the function's output (written as 128 lowercase hex in D), phi the
80-byte proof (160 lowercase hex in D). The suite is
ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381; constants.json vrf_suite); the
seed key is an Ed25519 key pair the signing service makes and rotates
with the signing key, its public half in the key-log entry
(seed_public_key). A reader verifies phi under that public key, obtains
nu, and recomputes s. Before 12 October 2026 nu was
HMAC-SHA256(k_arch, enc(gamma)), 32 raw bytes (64 hex), which only the
archive could recompute; a receipt from before that day keeps its
32-byte nu under the same reduction, and the code accepts both lengths
(constants.json seed_rule). DRAFT-5 (2026-10-26: re-synced from
constants.json; 2026-10-13: the
VRF nonce; 2026-09-04: archive-issued seed restored).

Per-step seed (paper sm:run, 2026-09-06): step i (0-based) runs under
  s_i = 1 + ( BE64( H( "certified-step-v1|" || BE64(s) || BE64(i) )[0..7] ) mod (2^31-1) ),
so two simulating steps draw independent streams while every draw
depends on s; the closure runs derive from s0 the same way; a step's
seed banner names s_i.

Reseed re-mapping (R, Python; Stata via the certified_seed command): an author request for seed k, in any step, seats
  derive(s,k) = 1 + ( BE64( H( "certified-reseed-v1|" || BE64(s) || tail(k) )[0..7] ) mod (2^31-1) ),
(2026-09-07: the base is the run's seed s, not the step's, so one literal seed in two scripts yields one stream, as in the author's own runs; the 09-06 s_i base changed the certified computation for such scripts)
with s as eight big-endian unsigned bytes and tail(k) as follows. A whole
number from 0 to 2^64 - 1, however the language holds it (R holds every
number as a double, so 7 is whole), contributes BE64(k), the paper's rule
(sm:binding), and the reseed line prints its decimal. Any other request,
which the paper leaves to the schema (sm:instr), contributes H(spelling),
the 32-byte hash of its spelling, and the reseed line prints that spelling:
an absent request is null; a whole number outside that range is its decimal;
a number with a fractional part, an infinity or NaN is the hexadecimal
floating-point text of capture/README.md, bare; a boolean, a string or an
array is enc's own. A whole number's tail is eight bytes and every other
tail is thirty-two, so no two requests share a tail, and a reader recomputes
derive(s, k) from the line alone: the decimal of a whole number from 0 to
2^64 - 1 is BE64, any other printed text is hashed (DRAFT-3, 2026-10-26; the spelling change
reseed-tail-hashed of fields/capsule.json). Before that day, in a
certificate whose spellings lack reseed-tail-hashed, the other request's
tail was its spelling's own bytes, an absent request was spelled 0 and a
fractional number as enc of its hex-float text, in quotes; a text whose enc
was exactly eight bytes then shared its tail with one whole number, and the
reseed line, which tells a number from text, still recomputed the seed
(2026-10-09, DRAFT-2).

Per-estimate seed sensitivity (certificate field seed_sensitivity):
continuous-seed-sensitivity-v1 is a descriptive two-seed diagnostic.
The baseline is the first closure run under s0 and the comparison is the
certified run under s. Pair only unique captured command identities by
(step, script, source line or recorded call, command, dependent variable,
coefficient-name set). Each row gives the baseline value, comparison
value, absolute movement, movement in baseline-SE units when the baseline
SE is positive and finite, both SEs, and the absolute SE movement, using
canonical hex-float spellings. Repeated identities, unpaired identities,
invalid numbers, same-seed comparisons, missing baseline, and unavailable
SE scales are coverage states, not zero movement and not sign or
significance flips (2026-09-10).
