# Signature verification criteria and trust root — DRAFT-4 (2026-12-04: every signature paired with ML-DSA-87 and the seed's one-way chain, after the revision of S7.2 of 4 December; spellings by this implementation until the schema names them; 2026-10-26: the seed key re-synced to the verifiable random function; 2026-09-03)
The paper's footnote (sm:binding) says the schema pins Ed25519
verification criteria so two implementations return the same verdict.
Adopt ZIP 215 (https://zips.z.cash/zip-0215) exactly: cofactored
verification; non-canonical encodings of A and R accepted as ZIP 215
prescribes (it rejects only an s outside the group order); batch- and
single-verification consistent.
Every signed object carries a statement_type (deposit, witness, head,
keylog, snapshot, publication, renewal) under the same domain-separation discipline as the
domain strings.  The signed bytes are enc(object) exactly.  Version 1
defines no DSSE/in-toto export (2026-09-04).
Trust root: the archive holds an OFFLINE root key used only to sign
key-log entries (fields/keylog-entry.json, ledger lines of kind K).
Readers pin two values: the root, and one Bitcoin block hash the stored
header chain must pass through (headers beyond it must meet the
chain's own difficulty rule).  Both are shipped inside the recognized
certificate software (verified by its published hash), and the root's
public key, the pinned block hash, and the key log are deposited under
version-specific DOIs beside the ledger snapshots.
Signing keys: one live Ed25519 key, rotated through the key log; key
id = H(k_pub); each key-log entry carries the public key bytes;
validity judged at the public dates the check reads (the block time of
D's proof for D; the confirmed time of the head covering W's ledger
line for W, whose ledger document is W with its signature; a head's
own confirmed time for a head); a retiring key's interval closes no
earlier than the latest confirmed public date of any statement signed
under it (a witness's covering head, a receipt's proof, a head's own
proof; 2026-09-07).
Seed key: beside the signing key the service holds k_seed, an Ed25519
key pair the signing service makes when it first starts and rotates with
the signing key at each rotation the key log records; used for
(nu, phi) = VRF(k_seed,priv, enc(gamma)) under
ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381) and for nothing else; the
private half never copied off the device, the public half in the
key-log entry (seed_public_key), so a reader verifies phi and obtains
nu; the two online secrets fail differently (a stolen signing key mints
certificates the ledger never saw; a leaked seed key makes future seeds
predictable and leaves no artifact), and the key log's entries cover
the seed key's generations on the same terms as the signing key (paper
sm:binding, sm:dataverse). Before 12 October 2026 the seed secret was
k_arch, a 32-byte HMAC secret, and nu = HMAC-SHA256(k_arch, enc(gamma));
receipts from before that day stay as issued (constants.json seed_rule,
hashing.md).
Double signatures (DRAFT, 2026-12-04): beside each Ed25519 key the
service holds an ML-DSA-87 key (FIPS 204, the pure variant, empty
context), made with it and never afterwards. Every signed object
carries both signatures over the same bytes enc(statement), as
{"statement": ..., "signatures": {"ed25519": <hex>, "mldsa87": <hex>}};
version 1 has no other spelling ({"statement": ..., "signature": <hex>},
Ed25519 alone, is the beta archive's, from before version 1, and is
refused at read). A document verifies only if both signatures verify
under both halves of its key; a missing or failing ML-DSA-87 signature
fails the document, and a key file with the Ed25519 half alone verifies
nothing. Every key-log entry names mldsa_public_key (with seed_public_key
and seed_chain_anchor), and every recognized custodian names its half;
there is no key from before (2026-12-08: the production archive starts
fresh, nothing from the beta carried over). The key id stays H(k_pub) of
the Ed25519 key. A key's halves are fixed for its life: no half is added
to an existing key or root, and a root with both halves is a new root (a
new archive). The root signs key-log entries doubly. Ed25519 is verified
as above; ML-DSA-87
as FIPS 204 prescribes, both signatures over the identical bytes, so a
reader without ML-DSA-87 still reads the Ed25519 verdict (the paper's
S7.2 on the post-quantum pairing; SLH-DSA for the root stays open).
The one-way chain (DRAFT, 2026-12-04): with each seed key the service
draws a chain of 2^20 links from a random last link, chi_(l-1) =
H("certified-seed-chain-v1|" || chi_l) (constants.json seed_chain);
the anchor chi_0 stands in the key-log entry (seed_chain_anchor) before
any receipt uses the chain, and the l-th receipt under the key carries
chain_index = l and chain_link = chi_l, each link once in order, and
its seed takes the link (seed_rule). A reader hashes the link forward
to the anchor (finding 6, part 6.1b). The links are handed out in
increasing order; an index may be skipped after a failure (the service
burns a link rather than risk using it twice), and no finding checks
order or uniqueness, which only the ledger's receipts show. The chain's
secret lives in the keys folder beside the private keys: the protection
is against a seed key derived from its public half, not against a copy
of the folder. A key's chain never changes; a used-up chain rotates the
key.
Heads (fields/head.json) may carry optional cosignatures by independent parties
("cosigners", not to be confused with the witness W); version 1 verifies none.
No author signature in version 1.
