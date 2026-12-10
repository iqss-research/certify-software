# certify_shared: what every repository connector shares

The pieces of a connector that do not depend on the repository (paper Appendix B), kept apart
from the Dataverse connector so that a second connector reuses them instead of copying them. The
Dataverse connector (`connectors/dataverse/`) keeps only Dataverse's own side: how the fields are
written there, how files and versions are read, the publish gate's wiring.

| Module | What it holds |
|---|---|
| `certify_shared/fields.py` | the Replication Certificate field's values from the archive's objects (the receipt, the certificate, the witness, the state, the custodian), the field names and labels in the block's order, the publication line's document |
| `certify_shared/citation.py` | the certified citation: the repository's citation text, its markup stripped, the draft's label replaced by the version to be, "Certified" at the end; the sentence for the paper |
| `certify_shared/notices.py` | the emails to authors (the seal, a failed later check, a receipt reissued for cause), each ending with where to turn; the contacts |
| `certify_shared/mailer.py` | sending one plain-text email over an encrypted connection |
| `certify_shared/watcher.py` | a failing timer: logged every time, mailed to the software contact once an hour |
| `certify_shared/store.py` | the connector's own records: registrations, pseudonyms, deposits, the event log; plain JSON files behind one lock |
| `certify_shared/uploaders.py` | the archive account an author deposits under: a stable pseudonym per repository identity, a fresh secret per registration |
| `certify_shared/lookups.py` | a deposit's state at the archive; the certified file among a version's files, by the fingerprint the repository holds |
| `certify_shared/evidence.py` | the count of Q records the author-callable command emitted, read from the evidence |

## Install

```bash
python3 -m venv .venv && ./.venv/bin/python -m pip install -e ../../core -e ../../archive -e .
```

A connector installs it with `pip install -e ../shared` (the Dataverse connector lists it as a
dependency).
