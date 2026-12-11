# headers.md -- the stored chain of Bitcoin block headers

Status: DRAFT (10 December 2026; the spellings are this implementation's, until the schema
names them). The paper's section on how the evidence ages ("Two duties of the archive") asks the
archive to store the Bitcoin block headers beside the proofs, once for all certificates, so that
the check of every certificate's dates runs with no network; its section on the trust root says
what makes a stored chain evidence: the block hash the reader pins beside the trust root, and
beyond that block the chain's own difficulty rule, header by header. Findings 8, 9 and 10 read
the chain.

## The served file

`GET /headers` answers the chain as one file, content type `application/octet-stream`: the
block headers as fixed 80-byte records in height order, the first record height 0 (the first
block), the n-th record height n - 1, nothing before, between or after the records. A header is
the 80 bytes Bitcoin's own serialization gives it, in this order and byte order:

| Offset | Bytes | Field | Spelling |
|---|---|---|---|
| 0 | 4 | version | little-endian signed integer |
| 4 | 32 | the hash of the block before it | as the chain carries it (the bytes of the double SHA-256, not reversed) |
| 36 | 32 | the Merkle root of the block's transactions | as the chain carries it; a timestamp proof's final digest at a Bitcoin attestation equals these 32 bytes exactly |
| 68 | 4 | time | little-endian unsigned integer, seconds since 1970 |
| 72 | 4 | bits | the difficulty target in compact form, little-endian |
| 76 | 4 | nonce | little-endian |

A block's hash, as a receipt's public random value spells it (`freshness_pulse.block_hash`) and
as a reader pins it, is the double SHA-256 of the 80 bytes with the bytes reversed, as hex.

`GET /headers?from=<height>&to=<height>` answers the records of those heights inclusive, clipped at
the archive's tip (the reader asked for `from`, so knows where the answer starts; an empty body
means `from` is beyond the tip); at most 50,000 records in one answer. The archive's `/health`
carries `"headers": {"tip_height", "tip_hash", "updated_unix"}`, the height and hash of the last
stored header and when the chain last grew (`null` values while the archive holds none).

The archive stores only blocks six confirmations deep, as the public random value reads them,
and extends the file from the block explorer it already reads, checking every header before
writing it (below). The whole chain is under a hundred megabytes and grows by about four
megabytes a year.

## What the checker requires of the file

`rulebook verify --headers <file> --pin-block <hash>` walks the file once before any finding:

- continuity: each record's previous-hash field equals the hash of the record before it;
- the network: the first record, when it is a known first block, says whose chain the file is
  (Bitcoin's, hash `000000000019d668…`, easiest target `0x1d00ffff`; or the signet test network's,
  hash `00000008819873e9…`, easiest target `0x1e0377ae`, used for trials and named as such in the
  report's notes), and the rules below apply with that network's easiest target; a file whose first
  record is not a known first block (a chain starting later) is taken for Bitcoin's;
- the difficulty rule: the first block's `bits` is the network's easiest target; inside a
  period of 2016 blocks every header's `bits` equals its predecessor's; at a period's start
  (heights that are multiples of 2016) `bits` is the predecessor's target scaled by the time the
  last period took (the last header's time less the first's, held between a quarter and four
  times two weeks), capped at the network's easiest target, and spelled in compact form as Bitcoin spells
  it (the top three bytes, shifted down one when their high bit would read as a sign);
- the proof of work: each record's hash, read as a little-endian number, is at most the target
  its own `bits` state.

A file that fails any of these is refused at the door (exit status 2), like an unreadable key.
With the file, the parts of findings 8, 9 and 10 that read a block are evaluated: 9.2 (the block
at the public random value's height carries its hash), 8.2, 9.4, 9.6d, 10.1d and 10.2d (a proof's
Bitcoin attestation ends in the Merkle root of the block at the attested height; the block's time
is the proof's confirmed time; the last two are the ledger heads' proofs), 9.5 (the arrival time
between the two block times, each widened by two hours, and the span within C_time) and 9.6e (a
reissue's cause). Without the file they stay unevaluated, as before.

The pinned block hash is located in the chain, and every block the findings read is reported as
confirmed by the pin (at or before the pinned block) or provisional (after it, or when no pin was
given or the pin is not in the file); the report's notes say where the pin sits and where the
chain ends. A block beyond the chain's tip leaves its part unevaluated with the tip named.
