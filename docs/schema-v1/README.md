# schema-v1: the machine-readable half of protocol version 1

The paper (King, Xu and Yang 2026) explains the meaning: what a commitment is, why the run's seed
cannot precede the deposit, what the findings of the check establish. Every hash in the protocol
is computed over bytes, and bytes come from spellings: whether a field is named one way or another
changes the encoding and so every signature. Prose cannot carry spellings faithfully, so they live
here, in files the implementation reads.

| File | What it holds |
|---|---|
| `constants.json` | The protocol's constants, with a note on each. |
| `fields/*.json` | The key names and order of every signed object and record. |
| `enc.md`, `hashing.md`, `pack.md` | The byte spelling of the encoding, the hash constructions and the packed folder. |
| `normalization.md` | What normalization removes before an output is fingerprinted. |
| `signatures.md` | The signature pair, the verification criteria and the trust root. |
| `headers.md` | The stored chain of Bitcoin block headers: the file the archive serves, the rules the checker holds it to, the parts of findings 8 and 9 it evaluates. |
| `capture/` | The capture code the certified run loads into R, Python and Stata, and the loading line. |
| `audit-patterns/` | The patterns the audit matches in the scripts. |
| `estimation-commands/` | The estimation commands the capture code records, per language. |

Every file carries its status at the top. The spellings marked DRAFT are this implementation's
until the paper's schema is designated; the paper is authoritative, and the fingerprint of the
designated schema will be the certificate's schema hash. Until then the list in
`core/rulebook/spellings.py` stands in.
